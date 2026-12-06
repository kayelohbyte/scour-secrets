# Contributing to scour-secrets

Thank you for your interest in contributing! This document explains how to
get started.

## Where to Contribute

The canonical repository is
[github.com/kayelohbyte/scour-secrets](https://github.com/kayelohbyte/scour-secrets);
the GitLab project is an automated push mirror of it.

- **Bug reports and feature requests:** open an issue on whichever platform
  you prefer — both are watched.
- **Code changes:** open a pull request on **GitHub only**. The mirror
  force-pushes GitHub state to GitLab, so a merge request merged on GitLab
  would be silently overwritten. Merge requests are disabled on the mirror.
- **Security vulnerabilities:** never open a public issue on either
  platform — see [SECURITY.md](SECURITY.md) for the private disclosure
  process.

Before writing code, read [DESIGN.md](DESIGN.md). It explains the
non-negotiable constraints (determinism, length preservation, no secret
logging, memory bounds, atomic writes) and will save you from opening a PR
that can't be merged.

## Getting Started

```bash
git clone https://github.com/kayelohbyte/scour-secrets.git
cd scour-secrets
cargo build
```

## Running Tests

```bash
# Run the full test suite (1,100+ tests)
cargo test

# Run a specific test file
cargo test --test scanner_tests

# Run benchmarks
cargo bench
```

## Linting

All code must pass clippy with no warnings:

```bash
cargo clippy --all-targets -- -D warnings
```

## Formatting

Code must be formatted with `rustfmt`:

```bash
# Check formatting
cargo fmt -- --check

# Auto-format
cargo fmt
```

## Optional: Local Pre-Push Hook

`scripts/setup-hooks.sh` installs a git pre-push hook that mirrors the CI
checks (fmt, clippy, tests, doc build) so failures surface before you push:

```bash
./scripts/setup-hooks.sh
```

Skip it for a single push with `SCOUR_SKIP_PUSH=1 git push`. CI runs the
same checks either way — the hook just shortens the feedback loop.

## Fuzz Testing

Eight fuzz targets are provided under `fuzz/fuzz_targets/`. Every span-editing
path (the byte-slicing risk surface) has one. Each target plants a canary
secret alongside the fuzzer-generated input and asserts it never survives into
the output (the leak oracle), in addition to catching panics. Fuzz testing
requires the nightly toolchain:

| Target | Purpose |
|--------|---------|
| `fuzz_regex` | Exercises regex compilation and scanning with arbitrary patterns and input data. |
| `fuzz_json` | Feeds arbitrary bytes through the JSON structured processor (span edits + tree walk). |
| `fuzz_yaml` | Feeds arbitrary bytes through the YAML processor to exercise alias bomb mitigations. |
| `fuzz_toml` | Feeds arbitrary bytes through the TOML processor (toml_edit span path). |
| `fuzz_xml` | Feeds arbitrary bytes through the XML processor (quick-xml span path). |
| `fuzz_csv` | Feeds arbitrary bytes through the CSV processor (csv-core span path). |
| `fuzz_ini` | Feeds arbitrary bytes through the hand-rolled INI parser. |
| `fuzz_archive` | Feeds arbitrary bytes through the tar / tar.gz archive processors. |

```bash
cargo +nightly fuzz run fuzz_json   # likewise for the other seven targets
```

## Test Suite

The test suite includes 1,100+ tests spanning unit tests (~700 across `src/`),
integration tests (~400 across 30 files in `tests/`), and property-based tests
(via `proptest`). Property tests verify length-preservation
(`replacement.len() == original.len()`) for all categories with random inputs,
plus chunk-size independence of the streaming scanner.

The most important tests are the **leak-invariant suites** — they guard the
project's core guarantee (no secret value ever reaches output, reports, logs,
or error messages) and any change touching replacement or output paths must
keep them green:

| File | Coverage Area |
|------|---------------|
| `tests/leak_matrix_tests.rs` | Combinatorial leak matrix: format × value class (plain / escaped / Unicode) × location × EOF style, with format preservation asserted alongside |
| `tests/canary_leak_tests.rs` | A sentinel value asserted absent from stdout, findings, JSON/SARIF/HTML reports, extracted context, and parse-error messages |
| `tests/input_source_matrix_tests.rs` | The same guarantee across input sources: stdin / file / archive / nested archive, checking every output file, archive entry, stdout, and stderr |

Other notable suites:

| File | Coverage Area |
|------|---------------|
| Unit tests in `src/*.rs` | Scanner, store, generator, strategy, secrets, atomic writer, report, processors |
| `tests/scanner_tests.rs` | End-to-end scanner behaviour |
| `tests/processor_tests.rs` | Structured processor correctness |
| `tests/archive_tests.rs` | Archive processing (tar, tar.gz, zip) |
| `tests/secrets_tests.rs` | Encryption, decryption, parsing |
| `tests/plaintext_secrets_tests.rs` | Plaintext secrets: parsing, auto-detect, CLI flag, replacement correctness, determinism, fail-on-match, zeroization |
| `tests/detection_quality_tests.rs` | Labeled detection corpus: recall, precision, chunk-boundary robustness |
| `tests/app_bundle_tests.rs` | App bundle behaviour (`--app`), discovered-value overlay |
| `tests/report_tests.rs` | Report generation |
| `tests/property_tests.rs` | Property-based tests (proptest) |
| `tests/audit_fix_tests.rs` | Regression tests for audit findings |
| `src/bin/scour/` (inline) | CLI argument parsing smoke tests |

## Adding Detection-Corpus Fixtures

`tests/detection_corpus/` holds the labeled cases scored by
`tests/detection_quality_tests.rs` (see
[docs/detection-quality.md](docs/detection-quality.md)). When adding cases:

- Secrets must be **synthetic**, and must never be committed as a contiguous
  scannable token — GitHub push protection rejects format-valid token shapes
  even when fake, and so will any secret scanner pointed at a checkout of
  this repo.
- Store the secret with `~|~` split markers roughly every 6 characters, and
  put `{{SECRET}}` in the context line where the secret belongs. The test
  loader (`Case::secret()` / `Case::text()`) strips the markers and
  substitutes the placeholder at runtime.
- A grep for provider prefixes (`ghp_`, `xoxb-`, `glpat-`, …) over
  `tests/detection_corpus/` must always return zero hits.
- Strings that must **not** match go in `negatives.yaml` — hard negatives
  (commit SHAs, UUIDs, base64 blobs) are just as valuable as positives.

Run `cargo test --test detection_quality_tests` to score your cases.

## Adding an App Bundle

Built-in bundles live under `apps/<name>/` as two files: `secrets.yaml`
(detection patterns for the app's key/token formats) and `profile.yaml`
(which files the app writes and how to scan them). Copy the closest
existing bundle as a starting point and verify against a sample file with
`scour-secrets <sample> --app <name> --dry-run`. Any fixture secrets follow
the corpus rules above. Please keep it to one bundle per PR.

## Minimum Supported Rust Version (MSRV)

The MSRV is **Rust 1.89**, driven by the dependency tree (`uuid` via
`rmcp`, plus `jiter`, `sha2` and others at 1.88) and enforced by the MSRV jobs in CI. Do not use
language features or library APIs that require a newer version without
updating `rust-version` in `Cargo.toml`.

**Policy:** raising the MSRV is a **minor** version bump (called out in the
changelog), not a breaking change. Only raise it when a dependency or a needed
language feature requires it — never gratuitously.

## Commit Guidelines

- Write clear, concise commit messages.
- Use the imperative mood in the subject line (e.g., "Add CSV depth limit"
  not "Added CSV depth limit").
- Keep commits focused — one logical change per commit.
- Reference issue numbers where applicable (e.g., `Fixes #42`).

## Pull Requests

1. Fork the repository and create a feature branch.
2. Ensure `cargo test`, `cargo clippy --all-targets -- -D warnings`, and
   `cargo fmt -- --check` all pass.
3. Add tests for new functionality.
4. Update documentation if public API changes.
5. Open a pull request with a clear description of the change.

## Security

If you discover a security vulnerability, **do not open a public issue**.
See [SECURITY.md](SECURITY.md) for responsible disclosure instructions.

## License

By contributing, you agree that your contributions will be licensed under
the Apache License 2.0.
