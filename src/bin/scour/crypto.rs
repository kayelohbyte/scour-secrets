use std::fs;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

use scour_secrets::secrets::{decrypt_secrets, encrypt_secrets, parse_secrets, SecretsFormat};
use scour_secrets::{atomic_write, atomic_write_private};

use crate::cli_args::{Cli, DecryptArgs, EncryptArgs};

/// Resolve a password from multiple sources (priority order):
///   1. `--password` CLI flag
///   2. `--password-file <PATH>` (read file, check Unix permissions)
///   3. `SCOUR_SECRETS_PASSWORD` environment variable
///   4. Interactive prompt via rpassword (stderr)
pub(crate) fn resolve_password(
    password_flag: bool,
    cli_password_file: &Option<PathBuf>,
    interactive_label: &str,
) -> Result<Zeroizing<String>, String> {
    if password_flag {
        if !can_prompt() {
            return Err("--password requires an interactive terminal. \
                 For non-interactive use, supply the password via \
                 --password-file or the SCOUR_SECRETS_PASSWORD environment variable."
                .into());
        }
        return prompt_password(interactive_label);
    }

    if let Some(path) = cli_password_file {
        return read_password_file(path);
    }

    if let Ok(pw) = std::env::var("SCOUR_SECRETS_PASSWORD") {
        if !pw.is_empty() {
            // Remove the variable immediately after reading so the plaintext
            // password is no longer visible to child processes or subsequent
            // /proc/<pid>/environ readers.
            //
            // Safety: `remove_var` is not thread-safe on Linux when other threads
            // concurrently call getenv/setenv (POSIX data race). This call is safe
            // here because it happens during single-threaded startup, before the
            // Rayon thread pool or any library worker threads are initialised.
            // Do NOT move this call to a context where worker threads are active.
            std::env::remove_var("SCOUR_SECRETS_PASSWORD");
            eprintln!("info: using password from SCOUR_SECRETS_PASSWORD environment variable");
            return Ok(Zeroizing::new(pw));
        }
    }

    // Fail with guidance rather than letting rpassword surface a raw OS error
    // (e.g. "Device not configured") when there is no terminal to prompt on.
    if !can_prompt() {
        return Err(format!(
            "a {interactive_label} password is required and no interactive terminal \
             is available to prompt for it. Supply it via --password-file or the \
             SCOUR_SECRETS_PASSWORD environment variable."
        ));
    }

    prompt_password(interactive_label)
}

/// Whether an interactive password prompt can be shown.
///
/// rpassword prompts on the controlling terminal (`/dev/tty`), not on stdin,
/// so piped input (`kubectl logs pod | scour-secrets -d`) can still prompt
/// when a user is at the terminal. Interactive means stdin is a terminal, or
/// stderr is a terminal and the controlling terminal can be opened. With both
/// stdin and stderr redirected (CI, scripts) no prompt is attempted.
fn can_prompt() -> bool {
    if io::stdin().is_terminal() {
        return true;
    }
    if !io::stderr().is_terminal() {
        return false;
    }
    #[cfg(unix)]
    {
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .is_ok()
    }
    #[cfg(not(unix))]
    {
        // rpassword reads the console (CONIN$) directly on Windows.
        true
    }
}

/// Read a password from a file, enforcing strict Unix permissions.
pub(crate) fn read_password_file(path: &Path) -> Result<Zeroizing<String>, String> {
    read_secret_file(path, "password file")
}

/// Read a one-line secret (a password, an API key) from a file. `what` names
/// the file in error messages, which never include its contents.
///
/// The file is opened once, and the permission check, the size check and
/// the read all use that handle, so the file cannot be swapped in between.
/// On Unix it must be mode 0600 or 0400. One trailing newline is dropped;
/// an empty result is an error.
pub(crate) fn read_secret_file(path: &Path, what: &str) -> Result<Zeroizing<String>, String> {
    use std::io::Read;
    const MAX_SECRET_FILE_BYTES: u64 = 4096;

    let file =
        fs::File::open(path).map_err(|e| format!("cannot open {what} {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat {what} {}: {e}", path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 && mode != 0o400 {
            return Err(format!(
                "{what} {} has permissions {:04o}; expected 0600 or 0400. \
                 Fix with: chmod 600 {}",
                path.display(),
                mode,
                path.display(),
            ));
        }
    }
    #[cfg(not(unix))]
    eprintln!(
        "warning: {what} permission checks are only available on Unix. \
         Ensure {} is not world-readable.",
        path.display(),
    );

    let size = meta.len();
    if size > MAX_SECRET_FILE_BYTES {
        return Err(format!(
            "{what} {} is too large ({size} bytes); expected ≤ {MAX_SECRET_FILE_BYTES} bytes",
            path.display(),
        ));
    }

    // Capacity for the whole bounded read up front, so the buffer never
    // reallocates and leaves an unzeroized copy behind.
    let mut contents = Zeroizing::new(String::with_capacity(MAX_SECRET_FILE_BYTES as usize + 1));
    file.take(MAX_SECRET_FILE_BYTES + 1)
        .read_to_string(&mut contents)
        .map_err(|e| format!("cannot read {what} {}: {e}", path.display()))?;
    if contents.len() as u64 > MAX_SECRET_FILE_BYTES {
        return Err(format!(
            "{what} {} is too large; expected ≤ {MAX_SECRET_FILE_BYTES} bytes",
            path.display(),
        ));
    }

    if contents.ends_with('\n') {
        contents.pop();
        if contents.ends_with('\r') {
            contents.pop();
        }
    }

    if contents.is_empty() {
        return Err(format!("{what} {} is empty", path.display()));
    }

    Ok(contents)
}

/// Prompt for a password on stderr with hidden input.
pub(crate) fn prompt_password(label: &str) -> Result<Zeroizing<String>, String> {
    let pw = rpassword::prompt_password(format!("Enter {label} password: "))
        .map_err(|e| format!("failed to read password: {e}"))?;

    if pw.is_empty() {
        return Err("password must not be empty".into());
    }
    Ok(Zeroizing::new(pw))
}

/// Resolve password for the default sanitize mode.
pub(crate) fn resolve_sanitize_password(cli: &Cli) -> Result<Zeroizing<String>, String> {
    // The same password decrypts an encrypted secrets file and keys the
    // deterministic HMAC generator; label the ask by what triggered it.
    let label = if cli.encrypted_secrets {
        "secrets decryption"
    } else {
        "deterministic key"
    };
    resolve_password(cli.password, &cli.password_file, label)
}

pub(crate) fn run_encrypt(args: &EncryptArgs) -> Result<(), (String, i32)> {
    let validate = args.validate && !args._no_validate;

    let password =
        resolve_password(args.password, &args.password_file, "encryption").map_err(|e| (e, 1))?;

    let plaintext = Zeroizing::new(
        fs::read(&args.input)
            .map_err(|e| (format!("cannot read '{}': {e}", args.input.display()), 1))?,
    );

    let format = args
        .secrets_format
        .or_else(|| SecretsFormat::from_extension(args.input.to_string_lossy().as_ref()));

    if validate {
        eprint!("Validating secrets file... ");
        match parse_secrets(&plaintext, format) {
            Ok(entries) => {
                eprintln!("OK ({} entries)", entries.len());
            }
            Err(e) => {
                eprintln!("FAILED");
                return Err((format!("validation error: {e}"), 1));
            }
        }
    }

    eprint!("Encrypting... ");
    let encrypted = encrypt_secrets(&plaintext, &password).map_err(|e| {
        eprintln!("FAILED");
        (format!("encryption failed: {e}"), 1)
    })?;

    atomic_write(&args.output, &encrypted)
        .map_err(|e| (format!("cannot write '{}': {e}", args.output.display()), 1))?;

    eprintln!("done");
    eprintln!(
        "Wrote {} bytes to '{}'",
        encrypted.len(),
        args.output.display()
    );
    eprintln!();
    eprintln!("To use with the sanitizer:");
    eprintln!(
        "  scour-secrets data.log -s {} --password",
        args.output.display()
    );

    Ok(())
}

pub(crate) fn run_decrypt(args: &DecryptArgs) -> Result<(), (String, i32)> {
    let password =
        resolve_password(args.password, &args.password_file, "decryption").map_err(|e| (e, 1))?;

    let encrypted = fs::read(&args.input)
        .map_err(|e| (format!("cannot read '{}': {e}", args.input.display()), 1))?;

    eprint!("Decrypting... ");
    let plaintext = decrypt_secrets(&encrypted, &password).map_err(|e| {
        eprintln!("FAILED");
        (format!("decryption failed: {e}"), 1)
    })?;

    if let Some(fmt) = args.secrets_format {
        eprint!("Validating... ");
        match parse_secrets(&plaintext, Some(fmt)) {
            Ok(entries) => {
                eprintln!("OK ({} entries)", entries.len());
            }
            Err(e) => {
                eprintln!("FAILED");
                return Err((format!("decrypted content is not valid {:?}: {e}", fmt), 1));
            }
        }
    }

    atomic_write_private(&args.output, &plaintext)
        .map_err(|e| (format!("cannot write '{}': {e}", args.output.display()), 1))?;

    eprintln!("done");
    eprintln!(
        "Wrote {} bytes to '{}'",
        plaintext.len(),
        args.output.display()
    );
    eprintln!();
    eprintln!("Remember to re-encrypt after editing:");
    eprintln!(
        "  scour-secrets encrypt {} {}.enc",
        args.output.display(),
        args.output.display()
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_temp(content: &[u8]) -> tempfile::NamedTempFile {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(content).unwrap();
        f.flush().unwrap();
        f
    }

    #[test]
    fn read_password_file_strips_lf() {
        let f = write_temp(b"mysecret\n");
        let pw = read_password_file(f.path()).unwrap();
        assert_eq!(pw.as_str(), "mysecret");
    }

    #[test]
    fn read_password_file_strips_crlf() {
        let f = write_temp(b"mysecret\r\n");
        let pw = read_password_file(f.path()).unwrap();
        assert_eq!(pw.as_str(), "mysecret");
    }

    #[test]
    fn read_password_file_no_trailing_newline() {
        let f = write_temp(b"mysecret");
        let pw = read_password_file(f.path()).unwrap();
        assert_eq!(pw.as_str(), "mysecret");
    }

    #[test]
    fn read_password_file_empty_after_strip_is_error() {
        let f = write_temp(b"\n");
        assert!(read_password_file(f.path()).is_err());
    }

    #[test]
    fn read_password_file_empty_file_is_error() {
        let f = write_temp(b"");
        assert!(read_password_file(f.path()).is_err());
    }

    #[test]
    fn read_password_file_oversized_is_error() {
        let f = write_temp(&vec![b'x'; 4097]);
        let err = read_password_file(f.path()).unwrap_err();
        assert!(err.contains("too large"), "expected 'too large' in: {err}");
    }

    #[test]
    fn read_password_file_preserves_internal_newlines() {
        // Only the trailing newline is stripped; embedded newlines stay.
        let f = write_temp(b"line1\nline2\n");
        let pw = read_password_file(f.path()).unwrap();
        assert_eq!(pw.as_str(), "line1\nline2");
    }
    #[cfg(unix)]
    #[test]
    fn read_secret_file_rejects_loose_permissions_without_echoing() {
        use std::os::unix::fs::PermissionsExt;
        let f = write_temp(b"sk-live-123\n");
        std::fs::set_permissions(f.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = read_secret_file(f.path(), "LLM key file").unwrap_err();
        assert!(
            err.contains("LLM key file") && err.contains("0644"),
            "{err}"
        );
        assert!(!err.contains("sk-live"), "{err}");
    }
}
