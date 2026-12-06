# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- **Streamed structured files follow `--strict`.** A structured file over
  `--max-structured-size` that a streaming processor (JSONL) failed to
  parse always stopped the run; now, as for smaller files, it is scanned
  as text with a warning unless `--strict` is set. Discovery also picks
  the buffered or streaming path by size, as the output pass does.
- **Stdin is read only when asked for.** With input paths, a pipe on stdin
  used to be read as an extra input on Unix (not on Windows), so a CI step
  or a `find | while read` loop could feed it unrelated data. Now stdin is
  read only when there are no paths or one of them is `-`, on every OS.
  `--output -` with several inputs is an error (exit 1); it used to create
  a directory named `-`.
- **One secret, one token.** A secret found under two labels, such as a
  `token` field (key-name signal, `custom:credential`) and an `api_key=`
  pattern (`auth_token`), got a different replacement for each. Opaque
  categories (`auth_token` and every `custom:<tag>`) now share one HMAC
  domain, and in random mode a value already mapped under one of them
  reuses that token. Deterministic output changes for custom categories.
- **`HmacHash` separates categories.** The library strategy hashed the
  value alone, so the same value got the same hash in every category,
  linking them across a document. It now hashes the category tag too, as
  `HmacGenerator` does. Its output changes for every input.
- **Releases run the test suite first.** The release workflow tests the
  tagged commit on Linux, macOS and Windows before it builds binaries or
  publishes to crates.io.
- **STABILITY.md** says what SemVer covers from 1.0: flags, exit codes,
  config and secrets files, output formats, the library root, the MCP
  tools, and what is deliberately not covered (detection rules,
  human-facing text).
- **Report and findings output are versioned and stable.** The `--report`
  JSON and every `--findings` line carry `"schema_version": 1`, described
  by JSON Schemas in `docs/schemas/`. Files are listed sorted by path and
  `pattern_counts` keys are sorted, so the output is the same for every
  thread count. `metadata.timestamp` (and SARIF `endTimeUtc`) is RFC 3339
  UTC (`2026-12-06T12:09:59Z`); it was `epoch+<days>d hh:mm:ssZ`, which
  SARIF consumers reject. Library: `REPORT_SCHEMA_VERSION`,
  `rfc3339_utc`; `FileReport::pattern_counts` and
  `ReportSummary::pattern_counts` are `BTreeMap`s.
- **A usage error exits 1.** Clap's default exit code for a bad flag was
  2, the code for "matches found", so a typo in a CI job read as a
  finding. Exit codes are now: 0 clean, 1 error (usage errors included),
  2 matches found, 130 interrupted.
- **Library: the public API is the crate root.** The modules are private,
  so `scour_secrets::scanner::StreamScanner` and the like become
  `scour_secrets::StreamScanner`. Items only the CLI and tests use moved to
  the hidden `scour_secrets::__internal`, with no compatibility promise:
  the individual processor types (use `ProcessorRegistry::get`),
  `record_mapped`, `literal_seed_acceptable`, `MIN_DISCOVERED_LITERAL_LEN`,
  `load_encrypted_secrets`, `load_plaintext_secrets`,
  `extract_allow_patterns`, `derive_key_argon2`, `merge_entropy_counts`,
  `shannon_entropy`, `ENTROPY_DELIMITERS`, `DETERMINISTIC_MIN_SAME_LENGTH`,
  `record_field_edits`, `DISCOVERED_LABEL_PREFIX` and `private_key_entries`
  (use `builtin_detector_entries`). Newly at the root: `AllowlistResult`,
  `MatchLocationsResult`, `SiblingPredicate`, `StructuredOutput`,
  `MappedValues`, `SecretsLoadResult`, `PatternCompileResult`,
  `builtin_detector_entries`. `ContentPipeline`, `StructuredOutput`,
  `EntropyConfig`, `EntropyCharset`, `FieldNameSignal`, `SiblingPredicate`
  and `ScanPattern` are `#[non_exhaustive]`: build a pipeline with
  `ContentPipeline::new(..).with_*(..)` and an entropy config with
  `EntropyConfig::default().with_*(..)`.

- **Library: the structured pass reports the values it mapped.**
  `ContentPipeline::structured_base` returns a `StructuredOutput` (bytes,
  field-edit count, `mapped`), and `format_preserving_scanner` and
  `discovered_literals` take those `MappedValues` instead of a
  `StoreSnapshot`. `record_mapped` collects the values any work maps on
  the current thread. `MappingStore::get_or_insert_unrecorded` maps a value
  consistently without recording it (not iterated, seeded or persisted).
  `ContentPipeline` has a new `fallback_profiles` field (with
  `output_profile_for`), and `ArchiveProcessor::with_fallback_profiles`
  sets it for archive entries; `FileTypeProfile::builtin_fallbacks` builds
  the JSON/YAML/TOML/env profiles the CLI uses.

- **MSRV raised to Rust 1.89** (from 1.86). This lets the MCP server build
  by default and lifts the version pins that held `json5` at 0.4, `jiter`
  at 0.13 and rmcp's `uuid` below 1.27.
- **Archive discovery matches the processing pass.** The pre-pass that
  collects structured field values now decompresses `.gz` entries, descends
  into nested archives, and runs the same edit-then-literal structured pass
  as plain files. Values that only appear in such entries (or in
  multi-document YAML entries) are now redacted in every other file of the
  run. Output for such runs, including `--deterministic` output, differs
  from earlier versions wherever these values now get redacted.
- **Entropy detection is never skipped silently.** Content that cannot be
  buffered (a structured file over `--max-structured-size` handled by a
  streaming processor, a file over 256 MiB written to stdout, an archive
  entry over the 256 MiB cap) now logs a warning naming it when entropy
  detection is on. With `--strict` the run fails instead. Archive entries
  of unknown size, including ones over `--max-structured-size`, are now
  buffered up to that cap so entropy detection runs on them; they used to
  stream without it. A `.gz` archive entry that turns out not to be
  gzip now gets entropy detection like any other small entry.
- **One label and one count rule for structured values.** A value a
  profile discovered is reported as `profile-discovered:<category>`
  everywhere; the per-file pass used to report the same value as
  `field:<category>`. In-place field edits count once each under
  `profile-field` for files, stdin and archive entries alike. Stdin used to
  count discovered values by store growth, and archive entries did not
  count field edits at all, so report totals for those inputs change.
- **A malformed profile-matched archive entry now logs a warning** naming
  the entry (never its content) before falling back to the scanner. It used
  to fall back silently.
- **`-f/--format`, `--log-format` and `--log-level` take a fixed list of
  values**, shown in `--help` and checked when the command line is parsed,
  so a typo fails with the valid choices instead of a later error. A bad
  `log_format` or `log_level` in a settings file or project config is a
  parse error for that file (see Behaviour changes).

### Renamed

These are breaking: the old spellings are gone, with no alias.

- **`test-pattern -P` → `-e`** (`--pattern` is unchanged). `-P` means
  `--password-file` everywhere else.
- **`template --overwrite` → `--force` / `-f`**, as in every other command.
- **`allow-test` → `test-allow`**, pairing it with `test-pattern`.
- **`--no-structured-handoff` → `--no-write-back`** and **`--handoff-file`
  → `--discovered-file`**, with the settings keys `no_write_back` and
  `discovered_file`. The old settings keys are ignored. The MCP tools'
  `no_structured_handoff` parameter keeps its name.
- **`--quick` → `--extra-pattern`.** Report labels are
  `extra-pattern:<position>`.

### Behaviour changes

- **`scan --findings` takes an optional PATH**, like the default mode. It
  used to be a plain switch, so `scan --findings out.ndjson` scanned
  `out.ndjson` as an input; now it writes the findings there. A bare
  `--findings` still writes to stdout, so put inputs before it.
- **A secrets file named `*.enc` is decrypted without
  `--encrypted-secrets`**, in the default mode, `scan` and project
  configs, as the MCP server already did. The flag still forces decryption
  for any other name. A plaintext file named `.enc` now fails to decrypt.
- **`--llm-key-file FILE`** replaces `--llm-key` (see Removed).
- **A config file that cannot be parsed or read stops the run.** An
  existing `.scour-secrets.yaml` (or the file `SCOUR_SECRETS_CONFIG` names)
  or `settings.yaml` that is not valid, or that has a value of the wrong
  type, used to be ignored with a warning, so settings such as `strict` or
  `exclude_path` silently stopped applying. The run now exits 1 with an
  error naming the file; `show-config` does the same. Set
  `SCOUR_SECRETS_NO_CONFIG=1` or `SCOUR_SECRETS_NO_SETTINGS=1` to skip a
  file while you fix it. `SCOUR_SECRETS_CONFIG` naming a file that does not
  exist is an error too; it used to warn and run without project config.

### Removed

- **`--llm-key KEY`.** A key in argv shows in process listings. Use the new
  `--llm-key-file FILE` (one line, mode 0600/0400) or
  `SCOUR_SECRETS_LLM_KEY`.

- **`--no-progress`** (default mode and `scan`), deprecated since the
  `--progress` flag arrived. Use `--progress off`; `scan` now accepts
  `--progress` too. The settings-file key `no_progress` still works.
- **The Deno MCP server (`scour-secrets-mcp`)** and its release artifacts.
  Register `scour-secrets mcp` instead: same tools and environment
  variables, minus `SCOUR_SECRETS_BIN` (the server runs its own binary).
  The end-to-end MCP suite moved to `tests/mcp_e2e/` and drives the
  built-in server.

### Fixed

- **The ansible bundle finds connection passwords under any key.** Its
  `ansible_*_pass` and `vault_password` rules matched top-level keys only,
  so an inventory-style `all.vars.ansible_ssh_pass` was left in place.
- **Docs: a bare field pattern matches a top-level key only.** The
  structured-processing guide said `password` matched at any depth; use
  `*.password` for that.
- **zip 2 → 9.** Clears six RustSec advisories against zip 2.6
  (RUSTSEC-2026-0367, -0368, -0369, -0429, -0545, -0548). They concern
  extraction APIs that scour-secrets does not call, but the old version
  failed the dependency audit.
- **Hooks keep a secrets path that starts at `/` on Windows.** It was
  treated as relative and prefixed with the repository root.
- **The git hooks block commits and pushes with secrets again.** The scan
  hooks passed files through `xargs`, which turns the "secrets found" exit
  code 2 into 1 (macOS) or 123 (GNU); the hook only blocked on 2, so every
  commit went through. This was broken since 0.9.0. A scan that fails now
  blocks too, instead of printing "unexpected exit code" and letting the
  commit through. The pre-push hook also lost its file list (a shell
  variable cannot hold NUL bytes). Re-run `scour-secrets install-hook`
  (with the same options) to update an installed hook. The rewritten hooks
  also close older gaps:
  - pre-commit scans the staged content (what the commit will contain),
    not the working tree, and includes renamed and type-changed files;
  - pre-push scans every commit being pushed as committed, so a secret
    added and later removed still blocks; merges are scanned for what
    differs from every parent;
  - a file named like a flag (`--help`) is scanned as a file, not parsed as
    an option, and a file named `-` is not read as standard input, in every
    hook;
  - a relative `-s` path resolves against the repository root, and the
    repository's `.scour-secrets.yaml` applies.
- **The sanitize-mode hook commits sanitized files.** It ran with
  `--output .`, which writes `*-sanitized` copies at the repo root, and
  then re-staged the untouched originals. It now uses `--in-place`, which
  skips symlinks instead of replacing them with a regular file.
- **`--app gitlab` no longer learns common words as names.** Scanner
  probes in the workhorse log (`/version`, `/config`, `/text`,
  `/actuator/gateway/routes`) were read as group and project names,
  replaced across the whole bundle (the `"version"` JSON key, `text/html`,
  `etc/selinux/config`) and saved to `discovered.yaml`, so every later run
  repeated it. A bare route like these is now replaced only where it
  appears and never seeded or saved; names in strong shapes (`/-/` routes,
  clone paths, `/groups/…`, `/users/…`, API IDs) are still scrubbed
  everywhere. GitLab's reserved top-level names (`uploads`, `assets`,
  `help`, …) are never treated as namespaces. Delete the values from an
  existing `apps/gitlab/discovered.yaml` (or the file itself) to undo past
  runs.
- **The key-name check runs without a profile.** JSON, YAML, TOML and env
  files (and archive entries and stdin of those formats) are now parsed
  even when no profile matches them, so a high-entropy value under
  `token`, `secret`, `api_key` and the like is replaced, as the docs
  said. Before, the check only ran on profile-matched files, and
  `{"token": "<random 40 chars>"}` passed through untouched. The
  `password=`/`api_key=` scanner patterns still run over the parsed file
  (inside other values and in comments too), and fields under those key
  names are replaced whole. Values found this way are not discovered
  run-wide. `--no-field-signal` turns the check off; `--force-text` skips
  parsing.
- **`password=`/`api_key=` patterns run inside profile-matched files.** The
  structured pass used to turn them off to avoid replacing a value twice,
  so a secret inside another value (`"cmd": "mysql --password=…"`), a
  connection string or a comment shipped verbatim, and `--fail-on-match`
  missed it. They now stay on; a match whose value the structured pass
  already replaced is skipped, so each secret keeps one token. A
  `password` field of 6+ bytes is now replaced whatever its entropy, as in
  plain text. Library: `MappingStore::is_replacement`.
- **Replacements keep the file parseable.** A detector whose match
  includes the value's quotes (`password = "…"`, the gitleaks
  `hashicorp-tf-password` rule) now replaces what is inside them, so TOML
  keeps a quoted string. A `password=` value no longer takes the closing
  `}` or `]` of structure opened before its key on the same line
  (`{password=…}`, YAML flow collections), nor the `\` of an escaped quote
  (`"run \"password=…\""` in JSON); a password that really ends in one of
  those bytes is still replaced whole. An auth-token detector skips a
  value the structured pass already replaced, as the key-value patterns do.
- **`--strict` stops on JSON/YAML/TOML/env that does not parse**, with or
  without a profile (exit 1, nothing written). It used to scan such a file
  as text and exit 0 unless a profile matched it.
- **Output no longer depends on the thread count.** Each structured file
  or archive entry adds its field values as literals for the rest of its
  content. It used to add every value the shared store gained while it
  ran, which, with entries processed in parallel, included values other
  entries were adding at that moment. So `-d` output from `--threads 4`
  and `--threads 5` differed (and varied between runs), and unrelated
  values got redacted in logs. Each pass now adds only the values it
  mapped itself.
- **Rewriting an existing file keeps its permissions.** Atomic writes
  created the replacement with the umask default, so an in-place rewrite
  dropped an executable bit and could widen a 0600 file.

- **Short field values no longer leak through env, ini, key_value, log and
  command_output profiles.** These processors have no span edits, and their
  redacted output was thrown away in favour of a rescan of the original
  bytes that only matched values of four or more characters that are not
  four-digit numbers. `PIN=1234`, `DB_PASSWORD=abc` and
  `gitlab_rails['smtp_password'] = "9271"` shipped verbatim, with or without
  `--strict`, in files, stdin and archives. The processor's own output is
  now used, and its replacements count under `profile-field`. A field rule
  now replaces its whole value where the rescan used to catch only part of
  it (a gitlab.rb `sentry_dsn` is replaced as a URL, host included).
  The same output is used when a YAML, JSON or TOML file's in-place edit
  pass fails: that output is re-serialized, so the file's comments and
  layout are lost, and a warning naming the file says so. (The rescan
  used to keep them, at the cost of the leak above.)

- **Password files are checked and read through one handle.** The
  permission check ran on an opened file but the read reopened the path, so
  a file swapped in between was read unchecked. `--password-file` and the
  new `--llm-key-file` now share one reader that opens the file once.

- **`--extra-pattern` (formerly `--quick`) patterns no longer leak into reports.** Each pattern's label
  was `quick:<pattern>`, so a literal secret passed to `--quick` appeared
  verbatim in the report, the findings and the run summary. Labels are now
  `extra-pattern:<position>` (1-based, in command-line order).

- **`scan --log-format` and `scan --log-level` now take effect**, as do
  the `log_format` and `log_level` settings-file keys; logging used to
  start before either was read. An explicit `--log-level` now beats
  `SCOUR_SECRETS_LOG`, as `--help` always said; the variable still beats a
  settings-file `log_level`.

- **Two values never share a replacement.** Length-preserving replacements
  of short values have few possible outputs (a one-character value has 16),
  so two different values of one category could get the same placeholder.
  The mapping store now checks every new replacement against the ones it
  has handed out and asks the generator for another candidate on a clash:
  first at the same length, then a longer `__SANITIZED_<hex>__` token.
  Values that did not clash keep exactly the replacement they had.
  `ReplacementGenerator` gains `generate_attempt`, with a default.
  Under `--deterministic`, values under 4 bytes always get a
  `__SANITIZED_<16 hex>__` token instead of a same-length one, so which
  value of a clashing pair was seen first (which varies between parallel
  runs) can no longer change the output.
- **`--strict` and `--max-structured-size` apply inside archives.** Both
  were ignored for archive entries: a malformed entry was always sanitized
  by the fallback scanner, and entries were parsed up to the fixed 256 MiB
  cap. A strict run now aborts on a malformed tar or zip entry and writes no
  output archive.
- **4-digit discovered values are no longer redacted run-wide.** A field
  value such as `8080` or `2026` found by a profile became a literal for
  every file in the run, rewriting ports and years in unrelated logs. The
  run-wide scanner now uses the same seeding rule as the per-file pass.
- **Bounded memory for archive entries without a size hint.** A
  profile-matched entry whose size was unknown (or understated) was read
  into memory whole before parsing. The read now stops one byte past
  `--max-structured-size`, and a larger entry streams through the scanner.
- **A structured file that falls back to the scanner keeps discovered
  values redacted.** When a profile-matched file failed to parse, or was
  over `--max-structured-size`, it was scanned without the values
  discovered in the run's other files, so a password found in `good.yaml`
  leaked from a malformed `bad.yaml`.
- **Help texts:** the `encrypt`/`decrypt` examples passed a value to the
  `--password` switch; `scan --report` and `scan --allow` described
  behaviour the default mode does not have; `init-hook` named the wrong
  settings directory.

### Added

- **`--in-place`** rewrites each input file with its sanitized version
  (atomically, keeping the file's mode). It cannot be combined with
  `--output`, `--dry-run` or stdin.
- **`scan` accepts `--quiet`, `-f/--format`, `--no-baseline`,
  `--include-binary` and `--force-text`**, with the default mode's
  meanings. They used to be fixed off.
- **`encrypt` and `decrypt` accept `-p` and `-P`** for `--password` and
  `--password-file`, the same letters as the default mode and `scan`.
- **`install-hook --app` accepts repeats and commas** like every other
  `--app`; a repeated `--app` used to be a parse error here.
- **Default-mode `--help` groups its flags** under Input and output,
  Secrets and keys, Detection, Reports, Context extraction, LLM, Logging
  and Performance.

- **Gitleaks detector pack.** The built-in baseline now includes 218 rules
  imported from the gitleaks default ruleset (MIT; see
  `THIRD_PARTY_NOTICES.md`) — Shopify, Databricks, Atlassian, Azure,
  Cloudflare, Datadog, every GitLab token prefix, Slack app/config tokens,
  Vault, Sentry, PyPI, `curl -u` / `-H Authorization` credentials and ~180
  more — up from ~30 provider patterns. Their test cases join the detection
  corpus (2,670 positives, 136 hard negatives, all checked across chunk
  boundaries). `scripts/import_gitleaks.py` regenerates both from a gitleaks
  checkout. Not imported: `generic-api-key` (noisy without gitleaks'
  stopword lists; `secret_kv` covers it), `private-key` and `jwt` (scour's own
  rules are stronger) and the path-only `pkcs12-file`.
- **Keyword gates for regex rules.** A `kind: regex` entry may carry
  `keywords: [...]`: the rule then only runs on scanned text containing one
  of them (ASCII case-insensitive), as in gitleaks. The imported rules use
  their gitleaks keywords, which keeps loose alternatives (a bare 40-hex
  token, a 32-char alphanumeric next to a vendor name) off unrelated logs.
- **Built-in MCP server: `scour-secrets mcp`.** The MCP server now ships
  inside the `scour-secrets` binary (cargo feature `mcp`, on by default). It
  is built on rmcp, the official Rust SDK, speaks protocol 2026-07-28
  alongside older revisions, and serves the same tools, parameters and
  guards as the old Deno server. New: read-only and destructive tool
  annotations, `structuredContent` with `outputSchema`, the three LLM
  templates as MCP prompts, and the crate version as the reported server
  version. Over `--http`, 2026-07-28 clients are served statelessly and
  older clients each get a session, so a client disconnecting no longer
  stops the daemon, and requests from browsers (`Origin` header) are
  refused.
- **Fuzz leak oracle.** All eight fuzz targets now plant a canary secret in a
  matched field of an always-valid document built around the fuzzer bytes and
  crash if the canary survives into the output — fuzzing now exercises the
  never-leak invariant, not just "doesn't panic". A committed seed corpus
  (`fuzz/seeds/`) bootstraps coverage, the CI corpus persists across nightly
  runs via a cache, and the nightly per-target budget rose from 30 s to 5 min.
- **Per-app discovered overlay.** `--app` runs now write discovered values to
  a per-app overlay file, `<app>/discovered.yaml`, instead of appending them
  to the bundle's `secrets.yaml`. Bundle files are never machine-mutated: the
  staleness check stays meaningful, `apps update` can refresh them cleanly,
  and real discovered values can no longer land in a shareable rules file.
  The overlay is loaded as an additional pattern source on later runs, so
  cross-run replacement consistency is unchanged. `apps update` migrates
  discovered literals an older version wrote into `secrets.yaml` to the
  overlay before restoring the shipped bundle bytes.

### Fixed

- **Private keys leaked by default.** The built-in rule matched only the
  `-----BEGIN RSA PRIVATE KEY-----` line, so the base64 body passed through,
  and `ENCRYPTED`, PGP, DSA and bare PKCS#8 headers were not matched at all.
  The new `private_key` rules redact the whole body of any `BEGIN … PRIVATE
  KEY` block — raw or `\n`-escaped inside JSON/env strings, flattened onto
  one line, with `Proc-Type`/`DEK-Info`/PGP armor headers, or truncated
  before its `END` line — and PuTTY `Private-Lines:` sections. The BEGIN/END
  lines are kept, so the output still says what kind of key was there.
- **Built-in detector fixes now reach existing installs.** Plain runs read the
  balanced patterns from the default secrets file, which is written once on
  first run, so detector improvements never applied to an existing install.
  The private-key and gitleaks rules are now a code-side pack loaded next to
  that file (and under every `--app` run); `--no-baseline` turns them off.
- **A secret inside another rule's context is no longer skipped.** When two
  matches overlapped, the scanner kept one and dropped the other even if the
  kept rule replaces only its capture group — so a `-H "Authorization: Bearer
  …"` token inside a multi-line `curl … -u user:pass` match leaked. Matches
  dropped in the first pass are now re-admitted when the bytes they replace
  don't overlap anything already being replaced. Precedence between rules
  that compete for the same bytes is unchanged, and ties between equal
  matches now go deterministically to the earlier rule.
- **Capture-group context could be split from its secret at a chunk
  boundary.** When the commit point fell between a capture rule's context
  (`linkedinToken = '`) and its secret, the context was emitted and the
  secret carried into a window where the rule could no longer match it,
  so it leaked. The commit point now never splits any match.
- **Multi-branch regexes redact the branch that matched.** When capture
  group 1 sits in an alternative a match did not take
  (`key=(\w+)|token:(\w+)`), the first capture group that matched something
  is replaced instead of the whole match — gitleaks' rule, so its
  multi-branch patterns port unchanged.

- **GitLab path-entity extraction fails closed.** A workhorse `uri`, puma
  `path` or gitlab-shell `original_command` value whose shape the extractor
  did not recognise was passed through verbatim, leaking group/project/user
  names that whole-value replacement used to scrub. Unrecognised paths now
  fall back to the rule's whole-value replacement, and the extractor covers
  more shapes: smart-HTTP clone URLs (`/ns/proj.git/info/refs`), `.git`-less
  SSH clones (`git-upload-pack 'ns/proj'`), `%2F`-encoded API IDs
  (`/api/v4/projects/ns%2Fproj`), bare and legacy namespace routes, groups
  named like Linux root directories, projects named like route keywords, and
  identity query keys (`?username=`) at any length. Protocol values such as
  `?service=git-upload-pack` are no longer mapped as tokens.
- **Discovered hostnames are rewritten inside hyphenated names.** Hostname
  literals treated `-` as part of the word, so `gitlab01-sidekiq-0`,
  `backup-gitlab01.tar` and similar kept the hostname.
- **The MAC/IPv6 hex-run guard no longer skips real addresses.** It now
  requires a complete 2–4 digit hex group beyond the separator, so an address
  next to an ordinary word (`nic-aa-bb-cc-dd-ee-ff`, `eth0-52:54:…`) is
  redacted again while fingerprints and timestamps are still left alone.
- **Password prompts work with piped input again.** The no-terminal guidance
  check looked at stdin, but the prompt reads the controlling terminal, so
  `kubectl logs … | scour-secrets -d` failed instead of prompting.
- **The output-filename warning no longer repeats the filename**, which is
  the very value it warns about, and only fires on a word-bounded match.
- **`--strip-values` fails closed instead of silently keeping every value.**
  The delimiter now defaults per input (`:` for YAML/JSON files or
  `-f yaml`/`json`/`jsonl` stdin, `=` otherwise), and a non-empty input in
  which the delimiter never occurs aborts the run rather than writing the
  input back out with all values intact. `--strip-delimiter` still overrides.
- **Inert secrets entries now warn instead of vanishing.** A `regex`/`literal`
  entry whose `pattern` is empty — the typical result of a misspelled field
  such as `value:` instead of `pattern:`, which serde ignores — now produces a
  per-entry warning (fatal under `--strict`) instead of being silently skipped.
- **`--deterministic` without a password source now fails with guidance.**
  When stdin is not a terminal and no `--password-file` /
  `SCOUR_SECRETS_PASSWORD` is available, the error names those sources and
  what the password keys ("deterministic key" vs "secrets decryption")
  instead of surfacing rpassword's raw "Device not configured" OS error. The
  `-d` help text now documents the password requirement.
- **`cargo test --no-default-features` builds and passes again.** Tests and
  benches using feature-gated modules or optional deps (`tar`, `flate2`,
  `zip`, `csv`, `quick-xml`) are now gated on `archive`/`structured`, the
  processor-registry test asserts xml/csv only when `structured` is enabled,
  and CI's feature matrix compiles all targets per combination
  (`clippy --all-targets`) and runs the core-library suite.

- **Literal patterns longer than the chunk overlap no longer leak at chunk
  boundaries.** The scanner's documented contract — "overlap should be ≥ the
  longest expected match" — was never enforced, so an occurrence of a long
  literal (e.g. a discovered multi-KiB value against the default 4 KiB
  overlap) that straddled a chunk boundary was partially committed to the
  output unreplaced. The scanner now knows every literal's length at
  construction and grows the effective overlap (and chunk, if needed) to
  cover the longest one, capped at 16 MiB to bound peak memory (a warning
  is logged past the cap — length only, never content). Found within
  seconds by the new fuzz leak oracle.
- **Reachable panic in multi-wildcard allowlist globs.** A glob with two or
  more `*` (e.g. `x*a*x`) matched against a value shorter than its prefix and
  suffix combined sliced an inverted range and panicked. The overlap guard
  the single-`*` branch already had now applies to the multi-wildcard path.
- **Entropy pass fails closed on store errors.** When the mapping store hit
  its capacity limit, a detected high-entropy token was emitted verbatim and
  still counted as replaced. `entropy_scan_bytes` now returns a `Result` and
  propagates the error, so the run fails instead of leaking (breaking change
  for library callers of `entropy_scan_bytes`).
- **`--app` names are validated on the sanitize path.** `--app ../../../x`
  (also settable via `app:` in a repo-local `.scour-secrets.yaml`) could load
  rules from — and write the discovered overlay to — an arbitrary directory.
  App names are now restricted to `[A-Za-z0-9_-]` (validated at argument
  time, and in the MCP server) as `apps update` already did.
- **Deterministic processor auto-detect.** When a profile's named processor
  declined the content, the fallback scanned processors in `HashMap` order —
  random per process, so the chosen processor (and output) could differ run
  to run. The registry now keeps processors in registration order.
- **Depth-bounded JSON span editing.** The span-edit path (the CLI's
  preferred JSON path) had no recursion guard, so deeply nested input
  (`[[[[…`) aborted the process with a stack overflow. It now enforces the
  same 128-level limit as the tree-walk path and returns an error.
- **`Debug` output no longer prints secret material.** `ScanPattern` (for
  literal patterns), `SecretEntry`, and the mapping store's key wrapper now
  redact pattern/value text in their `Debug` output — `{:?}` in consumer
  logging or failing-test output can no longer dump literal secrets.
- **Invalid span edits fail instead of being skipped.** An overlapping or
  out-of-range edit emitted by a processor bug was silently dropped, leaving
  that match unredacted in the output. `apply_edits` now errors; strict mode
  fails the run and non-strict runs fall back to the literal pass + scanner.
- **Multi-app runs warn when discoveries have no write-back target.**
  `--app a,b` without `--secrets-file`/`--handoff-file` silently dropped all
  values discovered by the structured pass; it now prints a warning pointing
  at `--handoff-file`.

## [0.20.0] - 2026-07-14

### Fixed

- **Large inputs no longer abort with "pattern count exceeds maximum
  allowed".** The 10 000-pattern cap (F-05) exists to bound `RegexSet`
  automaton memory, but it was applied to the *total* pattern count — even
  though literal patterns (every value discovered by a profile pass) are
  matched by Aho-Corasick and never touch the `RegexSet`. A profile pass over
  a large input (e.g. a full Dataiku DATA_DIR discovering ~48 000 field
  values) killed the whole run at the augmented-scanner build. The cap now
  applies to regex-bound patterns only; literals get their own far looser
  cap (500 000). `StreamScanner::new_with_max_patterns`'s `max_patterns`
  parameter accordingly now bounds regex patterns only.
- **Lenient JSON configs no longer skip the structured pass.** Config files
  written by relaxed parsers — Dataiku project `variables.json` /
  `localvariables.json`, hand-edited app configs — routinely carry comments,
  unquoted keys, trailing commas, or single-quoted strings that strict JSON
  parsing rejects, so their profile field rules (`*password*`, `*secret*`, …)
  were silently never applied and only the baseline scanner ran. The JSON
  processor's literal pass now falls back to lenient JSON5 parsing when
  strict parsing fails: field values are discovered, seeded into the store,
  and scrubbed by the format-preserving scanner as before. The span-edit pass
  stays strict; input that is not valid JSON5 either still reports the
  original strict parse error.

### Added

- **Deterministic mode is now configurable in config files.** `deterministic:
  true` is accepted in `settings.yaml` and `.scour-secrets.yaml`, and
  `seed_salt_file:` in `.scour-secrets.yaml` (resolved relative to the config
  file, like `secrets_file:`). A team can commit both alongside a shared
  profile so every member reproduces identical replacements without
  remembering `-d --seed-salt-file …`. Explicit CLI flags still win; the
  password is still required at run time (`SCOUR_SECRETS_PASSWORD`,
  `--password-file`, or prompt) and deliberately has no config-file field.
  New "Team setup" section in the CLI reference documents the shared-repo
  layout and the deterministic-mode verification-oracle caveat.
- **`--handoff-file` / `handoff_file:` — discovered-value overlay.** Redirects
  the structured-handoff write-back to a local plaintext file instead of the
  secrets file, and loads that file as an additional pattern source on later
  runs. A shared secrets file committed to a repository stays immutable while
  each user accumulates discoveries in a gitignored overlay; values the shared
  file already records as `kind: literal` are not duplicated into it. With a
  single `--app` and no `--secrets-file`, the handoff file also takes the
  write-back that previously went to the local app copy. The overlay must be
  plaintext — an encrypted file at that path is an error, never overwritten.
  A handoff file alone satisfies `--profile`'s requirement for a
  discovered-value destination.

## [0.19.0] - 2026-07-10

### Fixed

- **Trivial discovered values no longer corrupt the scanner pass.** The
  phase-1→phase-2 handoff applied *every* store entry as a global scan
  literal, so a structured field holding `"2"`, `"/"`, or `"default"` (e.g.
  Sidekiq job args) rewrote unrelated timestamps, paths, and protocol strings
  across the whole run. The `MIN_DISCOVERED_LITERAL_LEN` (≥4) gate that
  already guarded the secrets-file write-back now also applies to the
  augmented scanner and the archive per-entry literal delta, and is exported
  from the library.
- **Single-file gzip archive entries (`*.log.1.gz`) are decompressed,
  sanitized under their inner name, and recompressed.** Previously they fell
  through to the byte-level scanner over compressed data, which corrupted the
  gzip stream on any literal match and could never catch real plaintext.
  Entries that are not valid gzip still take the raw scanner fallback;
  `--force-text` keeps the old behavior.
- **Standalone `.gz` inputs get the same treatment.** A `config.json.gz`
  passed directly on the command line (or via the MCP `files` param) was
  skipped as a binary file; it is now decompressed, sanitized under its inner
  name (structured processors and profiles apply), recompressed, and written
  as `config.json.sanitized.gz`. New `ArchiveFormat::Gz` variant with
  `ArchiveProcessor::process_gz` / `discover_profiles_gz`; profile discovery
  (phase 1) also runs on standalone `.gz` inputs.
- **Hostname replacements keep at most the final two domain labels** (e.g.
  `env-x.gcp.tenant.net` → `<hex>.tenant.net`) instead of everything after
  the first dot. IP-shaped values in hostname-categorized fields — including
  `host:port` forms like `203.0.113.121:80` — route to the canonical IP
  formatters instead of leaking three of four octets, and a dotted value
  ending in an all-numeric label (a partial or mangled IP; real TLDs are
  alphabetic) is replaced entirely rather than keeping its tail.
- **The structured-handoff write-back preserves YAML comments**: existing
  secrets-file bytes are kept verbatim and new discovered entries are
  appended, instead of re-serializing (and stripping every comment from) the
  whole document. JSON/TOML and encrypted files re-serialize as before.
- **The run header no longer claims "built-in patterns only" when `--app` is
  active** without a secrets file (multi-app mode, `--no-structured-handoff`).
- **Upstream redaction masks pass through unrecorded.** A matched value that
  is already a mask — three or more repetitions of `*`, `•`, or `#`, as in
  GitLab's `password: ******` log lines — is no longer replaced with a
  realistic-looking token (which made upstream masking read as a leaked
  secret) and no longer persisted to the secrets file, where it would have
  rewritten every future mask as a fake credential.

### Added

- **`columns` processor** for whitespace-aligned, fixed-header command output
  (`ps aux`, `top -b`): field rules match header column names and replace the
  matching column in each data row, with span-edit support.
- **The gitlab app covers OS-level GitLabSOS files**: `sysctl_a`
  (`kernel.hostname` / `kernel.domainname`) seeds the short-form hostname so
  it is scrubbed from `hostname`, `uname`, `dmesg`, `syslog`, and the other
  files that carry it bare; `ps` / `top_cpu` / `top_res` USER columns are
  sanitized via the new `columns` processor. Sidekiq `args` gained
  `min_length: 8`, the workhorse `uri` rule keeps bare `/` health checks, and
  the allowlist now covers GitLab's own redaction markers (`[FILTERED]`,
  `[REDACTED]`, `REDACTED*`) plus ambient values (`root`, `git`, `default`,
  `nobody`, `(none)`) that must never propagate as literals.

### Changed

- **MCP: structured handoff now follows CLI defaults.** The server no longer
  forces `--no-structured-handoff` on every `sanitize` call — discovered
  literals persist into the write-back target when one exists (`secrets_file`,
  `namespace`, or a single `app`), exactly as the CLI does. A new
  `no_structured_handoff` parameter suppresses the write-back per call, and a
  `profile` without any write-back target auto-suppresses instead of erroring.
  `scan` remains read-only and never writes back.
- **MCP: sanitized archives and `llm_template` file outputs survive the
  call.** In inline mode (no `output_file`/`output_dir`) archive outputs were
  sanitized into the server's temp dir and deleted with it, and `llm_template`
  prompts referenced those deleted paths. Both now default to writing next to
  the input file, with the full path reported in the result.

### Fixed (MCP test infrastructure)

- **`mcp_client.ts` buffers partial stdout lines.** JSON-RPC responses larger
  than one pipe chunk (~64 KB) were split mid-line, failed to parse, and were
  silently dropped — the caller hung forever, indistinguishable from a server
  hang. The test suite also now isolates every spawned server with a
  throwaway `SCOUR_SECRETS_APPS_DIR` so app materialization and handoff
  write-back never touch the developer's real `~/.config`.

## [0.18.0] - 2026-07-09

### Changed

- **App bundles are user-managed files with an explicit update path.** The
  first `--app <name>` run materializes the built-in bundle into the apps
  directory (`SCOUR_SECRETS_APPS_DIR` or `~/.config/scour-secrets/apps`);
  from then on those files are the app — edit them in place, and the
  structured handoff appends discovered literals to the app's `secrets.yaml`
  as before. When the local `profile.yaml` differs from the bundle shipped in
  the binary (a newer release, or a local edit), runs print a one-line
  warning pointing at the new **`apps update`** command, which replaces
  `profile.yaml` and union-updates `secrets.yaml` (shipped entries missing
  locally are appended; discovered literals and user-added entries are
  preserved). Without `--yes` it prints a dry-run summary. `scour-secrets
  apps` marks local copies and available updates.
- **Removed `apps add`, `apps edit`, and `apps remove`.** Apps are plain YAML
  directories — create, edit, or delete them directly in the apps directory
  (`apps dir` prints the path; layout documented in docs/cli-reference.md).
  `apps edit`'s job is covered by the automatic first-use materialization,
  and `apps update <name>` also materializes a copy when none exists.

### Added

- **The gitlab app now covers the artifact shapes of real GitLab support
  bundles** (GitLabSOS and kubeSOS), closing gaps found by comparing against
  gitlab-scrubber and the kubeSOS collector:
  - GitLabSOS runit logs: the gitaly/sidekiq/workhorse stanzas match the
    extensionless `var/log/gitlab/<service>/current` paths (previously only
    `*.log` names, which never occur in a GitLabSOS tarball). Non-JSON
    (timestamp-prefixed) lines pass through via `skip_invalid` instead of
    failing the file.
  - New Rails log stanzas: `api_json.log`, `application_json.log`, and
    `product_usage_data.log` (whole `payload` Snowplow blob scrubbed). The
    `params` array `value` member is scrubbed in both `production_json.log`
    and `api_json.log`; the `key` member (a metadata label) is preserved.
  - kubeSOS artifacts: `helm get values` dumps (`all_values*.yaml`,
    `user_supplied_values*.yaml`), multi-document `helm_manifest.yaml`
    (Secret `data`/`stringData`, literal container env values), pod logs in
    `<app>_<container>.log` naming, and credential-looking env values in
    extensionless `kubectl describe` dumps (`describe_pods`, …).
  - `/etc/gitlab/gitlab-secrets.json` (the Omnibus master secret store) is
    scrubbed wholesale.
  - `.gitlab-ci.yml` job-level `variables:` blocks are matched in addition to
    the top-level block.

### Fixed

- **`--app` integration tests are hermetic.** `tests/app_bundle_tests.rs` now
  points `SCOUR_SECRETS_APPS_DIR` at an empty directory; previously a
  user-level bundle in `~/.config/scour-secrets/apps/<name>` silently shadowed
  the built-in bundle under test.

## [0.17.0] - 2026-07-08

### Added

- **`command_output` processor** for `> command` + output-block support dumps
  (Dataiku `diag.txt`, Elastic diagnostics, `mdiag`, sosreport-style files).
  Field rules glob-match the *command string* (`hostname*` matches
  `hostname --fqdn`); a rule with `sub_processor` delegates the block content
  (e.g. a `printenv` block to the `env` processor), a rule without one
  replaces the trimmed block as a single value. Prompt lines, separators, and
  unmatched blocks are preserved byte-for-byte. The `prompt_prefix` option
  (default `"> "`) adapts it to other dump styles. The sub-processor dispatch
  used by `key_value` heredocs is now shared in `processor::mod`.
- **The dataiku app captures the machine hostname and environment** from
  `diag.txt` (`hostname --fqdn` output; `printenv` delegated to the env
  processor for proxy/password/secret/token/key variables), catches the live
  `accessToken`/`identityToken` in `run/user-sessions.json`, and redacts
  whole-line base64 blobs (`run/shared-secret.txt`). Discovered values are
  seeded so bare occurrences in `uname` output, `sysctl.txt`, and logs are
  scrubbed too.
- **Entropy detection now runs on archive inner entries.** `kind: entropy`
  secrets entries and `--entropy-threshold` previously did nothing for files
  inside zip/tar archives (the pass lived in the CLI dispatch layer). The
  detection core moved into the library (`entropy` module, re-exported at the
  root) and `ArchiveProcessor` gained `with_entropy_configs`.

### Fixed

- **Seeded name-category literals now require word boundaries.** A discovered
  login like `admin` was replaced as a raw substring, rewriting
  `administrators` (silently defeating its own allowlist entry), JSON keys
  like `adminProperties`, and path segments like `dssadmin`. Tokens and
  passwords stay substring-matched.
- **IPv4 replacements are always valid addresses** (each octet keeps its digit
  count but is drawn from 0–255; no more `794.55.0.9`), and **URL replacements
  keep the scheme** (`https://` no longer becomes hex).
- **The structured-handoff write-back deduplicates within a batch** — the same
  value discovered under two categories was written to the secrets file twice.
- **`--app` bundle copies land in the documented config directory**
  (`~/.config/scour-secrets/apps`, honoring `XDG_CONFIG_HOME`; previously
  `~/.config/scour/apps`), and `show-config` now lists the directory, the
  provisioned apps, and the write-back behavior. The auto-created default
  secrets template is written owner-only (0600).
- **The "no secrets file or --app provided" warning no longer fires when one
  was given.** A provided config that yields no patterns, profiles, or entropy
  rules gets its own accurate message instead.

## [0.16.0] - 2026-07-08

### Security

- **Parse errors never echo secrets-file content.** A malformed TOML secrets
  file previously rendered the offending source line (with literal secret
  values) into the error on stderr; serde JSON/YAML data errors embedded
  mistyped values the same way. All three parsers now report format +
  line/column only.
- **TOML *data-file* parse errors never echo input content.** The structured
  TOML processor had the same bug as the secrets-file parser above: a
  malformed TOML input file rendered the offending source line — including
  any secret on it — into the `warn!`/error output during a `--profile` run.
  Both the re-serializing and the span-edit TOML paths now report line/column
  only.
- **The streaming scanner fails closed on invalid capture bounds.** If a
  match ever carried capture-group bounds outside the match bounds (not
  reachable with the `regex` crate; defensive path), the scanner previously
  emitted the full match *unreplaced*. It now falls back to replacing the
  full match.
- **XML parse errors never echo input content.** The structured XML processor
  rendered `quick-xml`'s error `Display` — which embeds element names
  (mismatched-tag errors) and, in some entity/attribute decode errors, the
  offending substring — into the `warn!`/error output. All XML parse, decode,
  and attribute error paths now report a byte position only.
- **MCP `test_pattern` / `test_allowlist` no longer pass candidate values on
  the command line.** Test values — which are frequently real secrets — were
  visible to every local user via `ps` while the subprocess ran. They are now
  piped over stdin (one per line); as a side effect, values starting with `-`
  are now testable, while empty values and values containing newlines are
  rejected with a clear error (the line protocol cannot carry them).
- **Encrypted secrets files now receive the structured-handoff write-back**:
  decrypt → merge discovered literals → re-encrypt (fresh salt + nonce) with
  the same password. The file on disk is never downgraded to plaintext, and
  the write-back fails closed (file untouched) on a wrong or missing password.
- **Key derivation switched from PBKDF2 to Argon2id** (memory-hard: 19 MiB,
  2 passes, 1 lane) for both the encrypted secrets-file key and the
  deterministic-generator seed, giving one modern KDF everywhere and dropping
  the `pbkdf2` dependency. Argon2id resists GPU/ASIC-accelerated offline
  brute-force far better than an iterated PBKDF2.
- **Warns when `--llm-endpoint` uses plain `http://` to a non-loopback host** —
  the API key and the (sanitized) prompt would travel in cleartext. A local
  model over `http://localhost` does not warn; `https://` never warns.
- **Encrypted secrets files carry a versioned header** (`SCOUR` magic +
  1-byte version, then salt/nonce/ciphertext). Encrypted-vs-plaintext detection
  is now exact instead of a content heuristic, so a plaintext file whose first
  token is a bare key can no longer be misread as ciphertext. A future KDF or
  parameter change bumps the version byte without changing the magic.

### Changed — BREAKING

- **Project renamed to `scour-secrets`** (crate, lib, and binary; previously
  `rust-sanitize` / `sanitize`). Env vars are now `SCOUR_SECRETS_*` (previously
  `SANITIZE_*`), the config directory is `~/.config/scour-secrets/`, the project
  config file is `.scour-secrets.yaml`, and the MCP binary is `scour-secrets-mcp`
  (server name `scour-secrets`). MCP *tool* names (`sanitize`, `scan`, …) and
  `-sanitized` output suffixes are unchanged.
- **API freeze ahead of 1.0.** Public structs and the `LengthPolicy`,
  `SecretsFormat`, `ArchiveFormat`, and `EntropyMode` enums are now
  `#[non_exhaustive]`: struct literals and exhaustive matches outside the
  crate no longer compile. Use the new constructors — `SecretEntry::new` +
  `with_*`, `ReportMetadata::new` + `with_*`, `FileReport::new`,
  `Replacement::new`, `EntropyMode::deterministic` — or serde. Result structs
  (`SecretsLoadResult`, `AllowlistResult`, `AutoLoadedSecrets`) must be read
  by field access instead of destructured exhaustively.
- **`load_secrets_auto` returns `AutoLoadedSecrets`** (named struct) instead
  of the nested tuple `((PatternCompileResult, Vec<String>), bool)`.
- The structured-handoff write-back now preserves the secrets file's own
  plaintext format — a `.json` secrets file previously came back rewritten as
  YAML, and `.toml` write-back failed outright.
- **Crypto format break (no migration).** The Argon2id switch and the new
  versioned encrypted-file header mean secrets files encrypted by 0.15.x no
  longer decrypt, and `--deterministic` output differs from earlier releases
  even with the same seed salt. Re-encrypt secrets files with `scour-secrets
  encrypt` and regenerate any shared deterministic datasets on 0.16.0+.

### Added

- `tracing` warning when an unknown bare category string (e.g. a typo like
  `emial`) silently maps to a custom category; use the `custom:` prefix to
  silence it. Category parsing is now consolidated in one place
  (`parse_category`) for both secrets files and profiles.
- Stability contract on `Processor` / `Strategy` / `ReplacementGenerator`:
  new trait methods will always ship with default implementations.
- Root re-exports for `ReportSummary`, `MatchLocationsResult`, `Replacement`,
  and the `secrets::` free functions.
- **`tracing-subscriber` is now gated behind the `cli` feature.** It is only
  used by the binary's logging setup; library-only consumers
  (`default-features = false`) no longer pull it (and its `json` / `env-filter`
  machinery). No effect on the default build or the CLI.
- **`ROADMAP.md`** documenting the stability posture, the path to 1.0, and the
  features deliberately deferred past 1.0.
- **Release: `cargo publish` to crates.io** is now automated in the release
  workflow (gated on the build matrix, with a tag-vs-`Cargo.toml`-version
  guard), so tagged releases reach crates.io instead of only shipping binaries.
- **CI: `cargo-semver-checks` job** that diffs the public library API against
  the latest crates.io release and fails a PR whose version bump is not
  semver-appropriate. It self-skips until the crate is first published (there
  is no baseline yet), then activates automatically.
- **Documented MSRV policy:** raising the MSRV is a minor-version bump (noted
  in the changelog), not a breaking change, and only happens when a dependency
  or a required language feature makes it necessary (README + CONTRIBUTING).

### Fixed

- **The structured-handoff write-back no longer persists trivially short
  discovered values.** A structured field that held a 1–3 character value
  (e.g. `v`, `id`) was written to the secrets file as a global `kind: literal`
  entry, which then matched that fragment everywhere in every subsequent run —
  corrupting unrelated text (`sensitive` → `sensiti9e`). Discovered literals
  now share the format-preserving scanner's minimum-length threshold
  (`MIN_DISCOVERED_LITERAL_LEN`, currently 4) for both in-run use and
  write-back, so a value the scanner would reject is never persisted. Existing
  secrets files that already accumulated such short literals should have them
  removed by hand.

## [0.15.0] - 2026-06-26

### Security

- **Fixed a chunk-boundary secret leak in the streaming scanner.** A single
  match longer than the scan window (`chunk_size + overlap`) was matched
  greedily to the window edge, committed as a *complete* replacement, and its
  continuation in the next chunk was emitted **verbatim** (the continuation no
  longer matched the pattern). This affected unbounded patterns (`url`,
  `credential_url`, `secret_kv`, long token/base64 runs). The scanner now
  carries an edge-touching match into the next window instead of committing a
  truncated one, so matches up to `chunk_size` are always seen in full. A
  single match longer than `chunk_size` (pathological) is now redacted with a
  fixed `__SANITIZED_OVERLONG__` marker rather than leaking its tail. See
  SECURITY.md §16.

### Added

- **`--randomize-length` ("format doesn't matter") replacement mode.** Opt-in
  flag that draws each replacement's length from a per-category band derived
  from the hash, independent of the original, so the output no longer leaks the
  secret's length. Output stays type-valid (a number stays digits, an email
  stays an email, a path keeps its extension) and preserved substrings (email
  domain, file extension, ARN/Azure known segments) are unchanged. Composes with
  `--deterministic`. Canonical-shape categories (UUID, MAC, IPv4/6, container ID,
  Windows SID, JWT) keep their natural length. Exposed in the library as
  `LengthPolicy` / `Generator::with_length_policy`. See SECURITY.md §4.
- **Per-install deterministic seed salt.** The PBKDF2 salt for `--deterministic`
  mode is now a unique, secret, per-install value (generated and persisted at
  `<config_dir>/seed-salt`, mode `0600`) instead of a global constant. This
  prevents a single password→seed table from attacking every install, and
  closes the off-box dictionary-confirmation attack against shared output.
  Override with `--seed-salt-file <PATH>` or `SCOUR_SECRETS_SEED_SALT` to share a
  salt across machines for reproducible team output. See SECURITY.md §4.
- **`min_length` / `max_length` secrets-file fields are now enforced.** These
  documented per-entry bounds were previously dropped during pattern
  compilation; matches outside `[min_length, max_length]` are now discarded.
  `max_length` also bounds greedy patterns before the over-long redaction path.
- **Scripted demo recordings** under `docs/demos/` — four flows (zero-config
  scan, dry-run/CI gate, app bundles, pipe/structured fields) captured as both
  VHS GIFs and asciinema casts, regenerable via `docs/demos/render.sh`. The
  quickstart GIF is embedded in the README.

### Changed

- **BREAKING (deterministic output):** because the seed salt is now per-install,
  deterministic output changes versus prior versions. To reproduce pre-upgrade
  output, set `SCOUR_SECRETS_SEED_SALT=scour-secrets:deterministic-seed:v1` (the
  legacy constant). Cross-machine reproducibility now requires copying the
  `seed-salt` file or setting the env/flag to a shared value.

### Fixed

- **First-run creation of the default secrets file and the per-install seed
  salt is now atomic and safe under concurrent first runs.** Each is written to
  a temp file and then claimed (rename / `hard_link`), so a parallel first run
  can no longer observe a half-written file. Previously two concurrent first
  runs could persist different seed salts (inconsistent deterministic output),
  or a run could load a half-written secrets file and fall through to zero
  patterns (an unsanitized passthrough). First-run write errors now fail closed
  instead of silently running with no patterns.

## [0.14.1] - 2026-06-24

### Added

- **`--no-baseline` flag.** Opts out of the built-in baseline detectors for
  app-only precision (use an app bundle's curated rules and nothing else). The
  baseline is composed by default; this is the escape hatch when over-redaction
  matters more than recall.

### Changed

- **Connection-string and `key=value` secrets are redacted in place, preserving
  surrounding context.** The baseline `credential_url`, `password_kv`, and
  `secret_kv` detectors now capture just the secret, so the scheme, host, port,
  database, query params, and the `key=` name survive:
  `postgres://app:secret@db:5432/orders?sslmode=require` →
  `postgres://‹token›@db:5432/orders?sslmode=require`, and
  `password=secret,ssl=True` → `password=‹token›,ssl=True`. The `password_kv`
  value class also stops at the structured separators `, ; &` so trailing
  parameters aren't swallowed. Previously the whole URI / whole `key=value…` run
  was replaced, destroying troubleshooting context. `credential_url` also now
  matches the password-only form `redis://:secret@host` (empty username), which
  was previously only caught incidentally (by the email detector) and leaked on
  `localhost`/IP hosts. (These improvements made the whole-URI connection-string
  rules in the `mongodb`, `mysql`, and `redis` bundles redundant — removed; see
  Fixed — and the `DATABASE_URL` / `REDIS_URL` / `CELERY_BROKER_URL` /
  `JDBC_DATABASE_URL` / `CLOUDINARY_URL` / `BONSAI_URL` whole-value field rules
  in the `django`, `mysql`, `heroku`, `rails`, and `redis` bundles were removed
  in favor of the precise baseline, plus `ELASTICSEARCH_HOSTS` in the
  `elasticsearch` bundle and `*.datasource.url` / `spring.datasource.url` in the
  `spring-boot` bundle, whose URL holds no secret — the credentials are separate
  username/password properties.) `credential_url` is now ordered before the generic
  `url` detector so a credential-bearing `https://user:pass@host` URL is redacted
  precisely rather than whole (the generic detector still redacts plain URLs).
- **The built-in baseline detectors are now composed under `--app`, not just on
  a plain run.** App bundles are now a layer *on top of* the generic baseline
  (email, IP, UUID, URL, home path, common token shapes) rather than a
  replacement for it, so `scour-secrets --app <name>` scrubs generic PII in
  unstructured dumps that the bundle's curated rules don't target. Previously the
  baseline only loaded when no app/secrets file was given, so e.g. a Dataiku
  diagnosis sanitized with `--app dataiku` still shipped every email, IP, UUID,
  and `/home/<user>` path in its `*.txt`/log files. Pass `--no-baseline` for the
  old app-only behavior. This raises recall (the right default for a one-way
  egress scrubber) at the cost of more aggressive redaction; bundle allow-lists
  tune the false positives.
- **`user_home_path` redacts only the username, preserving the path.**
  `/home/alice/.ssh/id_rsa` now becomes `/home/‹token›/.ssh/id_rsa` instead of
  replacing the whole `/home/alice` span, so sanitized paths stay readable. The
  segment charset no longer includes `.`, so the match can't swallow file
  extensions (`/home/foo.html` → `/home/‹token›.html`), which also makes the
  `/home/`-namespaced web-route false positives cosmetically harmless. No real
  usernames are missed (POSIX usernames contain neither dots nor slashes).
- **Baseline `aws_access_key_id` now covers all AWS unique-ID prefixes**
  (`ABIA ACCA AGPA AIDA AIPA AKIA ANPA ANVA APKA AROA ASCA ASIA`), not just the
  four access-key/STS prefixes — so role (`AROA`), user (`AIDA`), and other
  unique IDs are caught everywhere. The redundant per-bundle JWT and AWS-key
  rules that re-implemented baseline detectors were removed from `aws-cli`,
  `bruno`, `har`, `insomnia`, `postman`, and the `postgres://…@…` rule from
  `postgresql` (all now covered by the composed baseline `jwt` / `credential_url`
  detectors). No detection coverage is lost.
- **Dataiku bundle: allow the DSS service-account paths and vendor URLs.**
  `/home/dataiku` (via the already-allowed `dataiku` username), `/home/projects`
  (via `projects`), and `https://*.dataiku.com*` (public docs/help/update — not
  customer endpoints) are passed through, now that the baseline composes under
  `--app dataiku`.
- **GitLab bundle: added 6 missing token types, fixed the log profiles, and
  expanded `gitlab.rb` coverage.** New token-prefix detectors for OAuth
  application secrets (`gloas-`), pipeline trigger (`glptt-`), incoming mail
  (`glimt-`), workspace (`glwt-`), feature-flags client (`glffct-`) tokens, and
  the `glrtr-` runner-registration variant — previously only 7 of GitLab's token
  types were caught. The `gitlab.rb` profile now also redacts the
  OAuth/Azure/object-store identifiers from gitlab-scrubber's `sensitiveKeyPatterns`
  (`client_id`, `app_id`, `application_id`, `tenant_id`, `accountname`,
  `_account_name`, `bucket`), and the production-log profile adds
  `meta.namespace` / `meta.root_namespace`.

- **Structured redaction is now span-based — fully format-preserving and
  leak-free.** JSON, JSONL, YAML, TOML, XML, and CSV are sanitized by replacing
  each matched value at its **exact source byte span** rather than
  re-serializing the parsed tree (which lost comments/formatting) or matching the
  parsed value against the raw bytes (which leaked values escaped in the source).
  Comments, key order, quoting style, whitespace, and the escaping of unrelated
  content are preserved byte-for-byte, and each value is redacted **as it appears
  in the source** — so values written `\/` or `\uXXXX` (JSON), as XML entities,
  with CSV `""` doubling, or as quoted/escaped YAML/TOML scalars are hit directly
  and never leak. Applies across standalone files, stdin, and archive entries; a
  processor that can't parse an input falls back to the previous behavior.
  New byte-span parser dependencies: `toml_edit` (TOML), `jiter` (JSON/JSONL),
  `saphyr-parser` (YAML), and `csv-core` (CSV); XML reuses `quick-xml`.
  Non-escaping processors (INI, env, key-value, log-line) are unchanged.

### Fixed

- **Extensionless config files matched by a profile now redact.** A profile's
  extension gate is a hard prerequisite, so a profile listing `extensions:
  [".yaml"]` (etc.) skipped extensionless files even when its `include` named
  them — the standard kubeconfig `~/.kube/config` leaked `client-key-data` /
  `client-certificate-data`, and extensionless nginx vhosts under
  `sites-available/` / `sites-enabled/` leaked `server_name` and proxy targets.
  Both bundles now also list `""` in `extensions` (matching the aws-cli pattern),
  so the include list governs the match.
- **fstab: server addresses after the first mount line no longer leak.** The
  CIFS (`//host/share`) and NFS (`host:/export`) server-address patterns were
  anchored with `^` but lacked the multiline flag, so `^` matched only the start
  of the whole file — every mount line after the first kept its server address
  unredacted. The patterns now use `(?m)`. (The redundant first-column device-IP
  rule was dropped; the baseline `ipv4` detector already matches every line.)
- **Profiles with a path-anchored `include` now match plain files.** The
  structured-vs-scanner decision and profile lookup for a plain file used only
  its basename, so an `include` with a path component — `group_vars/*.yml`,
  `.aws/credentials`, `.circleci/config.yml` — matched during the phase
  partition (which uses the full path) but failed during actual processing,
  silently dropping the file to the plain scanner with its profile inert. The
  field rules in the `ansible`, `aws-cli`, and `circleci` bundles (and any
  path-anchored profile) were effectively dead for on-disk files. File dispatch
  now matches on the full path, consistent with the partition. (Archive entries
  were unaffected — they already matched on the entry path.)
- **Three app bundles had silently-dropped (non-compiling) regex patterns.**
  The Rust regex engine rejected them at load — `mongodb` and `mysql` connection-
  URI rules used an unsupported trailing look-ahead `(?=…)`, and `redis`'s Azure
  connection-string rule blew past the compiled-size limit via a unicode
  `[\w\d.-]{1,100}` host class — so those detectors never ran. No leaks resulted
  (the composed baseline covered these cases), and with the baseline now redacting
  connection-string secrets precisely (below), all four URI rules in those bundles
  were removed as redundant — the baseline handles them with less collateral. The
  `kubernetes` service-account-token rule, a plain JWT already covered by the
  baseline `jwt` detector, was likewise removed.
- **The run summary now counts in-place structured field redactions.** Profile
  field edits on a plain structured file are applied as exact span replacements
  and never re-matched by the scanner, so they were invisible to `total_matches`
  — the summary printed `Redacted: nothing` (or undercounted) while the file was
  correctly scrubbed. The structured edit pass now reports its edit count, folded
  into the summary under a `profile-field` bucket (per-category attribution isn't
  available at the span-edit layer). Archive and stdin paths, which already count
  these via the augmented scanner / store growth, are unchanged.
- **A profile that declares a non-structured extension now actually runs.**
  The structured-vs-scanner decision was made purely from the file extension
  (`is_structured_filename`), so a profile declaring e.g. `extensions: [".log"]`
  was silently dropped to the plain scanner and its field rules never fired —
  even though profile *selection* already matched the file. The gate is now
  profile-aware (a file is structured-eligible if its extension is structured
  **or** a loaded profile matches it), applied to both the discovery pre-pass and
  the output pass. This revived the GitLab bundle's five `.log` log profiles
  (production/sidekiq/workhorse/gitaly/shell), which were dead code; they are also
  switched from the single-document `json` processor to `jsonl` so every line of
  these line-delimited logs is scrubbed, not just the first. Regression test in
  `tests/app_bundle_tests.rs`.
- **VCS and hidden directories are now actually pruned during a directory walk.**
  Skipping the directory *entry* still let walkdir descend into it, so `.git/`
  contents and hidden-directory contents (e.g. `.secretdir/inner.txt`) were
  processed and written to the output despite "VCS dirs always skipped" and the
  `--hidden` documentation. The walk now prunes the whole subtree (the
  explicitly-provided root is never pruned).
- **stdin is now discovered before structured files are written.** A value seen
  only as a matched field in stdin reappearing in another file (e.g. a comment)
  used to leak from that file, because stdin was processed *after* the structured
  output pass. stdin discovery now runs alongside files/archives, before the
  augmented scanner and the structured-file output, so its values are redacted
  everywhere. (A value that is structurally undiscoverable — not in the secrets
  file and not a matched field anywhere — still cannot be redacted, by design.)
- **No-leak hardening across input sources (found via an input-source matrix).**
  A new `tests/input_source_matrix_tests.rs` asserts the core rule — a secret
  never appears in output, stdout, or stderr/logs — across every combination of
  stdin / file / archive (incl. archives nested in archives, a file per
  processor type, canaries spanning sources, special/escaped/Unicode values),
  reading the actual bytes of every artifact. It found two leaks, both fixed:
  - **Literal secrets leaked into the `Redacted:` summary / findings / logs.** A
    `literal` secrets-file entry with no explicit label defaulted its label to
    its own pattern — the raw secret value — which is printed in the summary and
    reports. Literals now default to `literal:<category>`; regex patterns (not
    themselves secrets) still default to their text.
  - **`--format` forced *file* inputs to the stdin format, leaking escaped
    values.** Piping structured stdin needs `--format`, but it also clobbered
    accompanying files (e.g. `--format json` made a `.yaml` file parse as JSON →
    no structured edits → its escaped values leaked). A file whose extension
    already maps to a structured format now keeps it; `--format` only fills in
    for stdin and untypeable inputs.
- **No-leak hardening across formats (found via a systematic leak matrix).**
  Six issues in the span-based path are fixed, each with regression coverage in
  `tests/leak_matrix_tests.rs` (format × value-class incl. Unicode/TSV × location
  × scope × EOF/BOM):
  - **CSV:** the last field of a file with **no trailing newline** was dropped
    (and, if it matched a rule, leaked) because the `csv-core` loop broke on
    `InputEmpty` before the EOF flush call.
  - **Cross-location escaped values:** a value discovered in a matched field
    leaked when it reappeared in an **unmatched** field of another file that
    escaped it differently (JSON/YAML `\"`, CSV `""`, XML `&quot;`). The
    span-edit discovery path no longer skips registering the format-escaped
    store aliases the phase-2 scanner relies on.
  - **XML unmatched attributes:** the escaped alias over-escaped `'`/`>`, missing
    the realistic double-quoted-attribute form; context-specific XML alias forms
    are now registered.
  - **YAML quoted scalars:** a `"…"`/`'…'` value followed by an inline
    `# comment` lost the comment (saphyr's span runs to end-of-line); the span is
    now clamped to the closing quote.
  - **BOM-prefixed JSON/JSONL:** a leading UTF-8 BOM made jiter error, so a
    matched value was never redacted; the BOM is now skipped for parsing and
    preserved in the output.
  - **YAML multi-byte UTF-8:** a matched scalar following multi-byte content
    (e.g. an accented header comment) was sliced at the wrong byte position and
    the output corrupted, because saphyr's `Marker::index()` is a character
    count, not a byte offset; char indices are now translated to byte offsets.
- **`process()`-path alias parity.** The non-span path (INI, env, key-value, and
  the oversized-file fallback) now registers the same cross-format escaped
  aliases as the span-edit path, so a value discovered on either path is redacted
  wherever it reappears escaped in another file.
- **Structured entries inside archives now preserve comments and formatting.**
  A profile-matched entry in a `.zip`/`.tar`/`.tar.gz` was re-serialized from its
  parsed tree, which silently dropped YAML/TOML comments and reflowed JSON
  whitespace and key spacing — unlike standalone files, which are byte-preserving.
  Archive entries now redact field values (and non-structural patterns) over the
  original bytes, matching the plain-file path: comments, key order, and
  whitespace are preserved, and a secret that also appears in a comment is still
  redacted.

### Upgrade notes

- **A previously-seeded local app copy shadows these built-in bundle changes.**
  The first time you run `--app <name>`, sanitize writes a user-local copy of the
  bundle to `$SCOUR_SECRETS_APPS_DIR/<name>/` (the two-pass write-back target), and on
  later runs `load_app_bundle` loads that copy in preference to the embedded
  built-in. So if you ran a bundle under 0.14.0, the connection-string rule
  removals, new GitLab token types, expanded AWS prefixes, and Dataiku allow-list
  above will **not** take effect until you refresh the copy. Re-sync with
  `scour-secrets apps remove <name> --yes` (then re-run `--app <name>`), or delete the
  stale directory under `$SCOUR_SECRETS_APPS_DIR`. Custom edits you made to that copy
  are intentionally preserved — this only matters for bundles you hadn't
  customized.

## [0.14.0] - 2026-06-21

### Added

- **Cargo feature flags** for slimmer library builds. The crate now exposes
  `cli` (clap/ureq/walkdir/ctrlc/rpassword), `archive` (zip/tar/flate2), and
  `structured` (csv/quick-xml) features, all on by default. Library-only
  consumers can opt out via `default-features = false` and re-enable only what
  they need; JSON/YAML/TOML/INI/env/key-value/log-line and the streaming
  scanner remain always-on. Default builds (`cargo install`, release artifacts)
  are unchanged.

### Changed

- **Documented MSRV corrected to 1.86** across README, DESIGN.md, and
  CONTRIBUTING.md to match `Cargo.toml` and CI (docs previously lagged at 1.74).

### Fixed

- **Duplicate values across structured files leaked in all but the first.**
  When several profile-matched files were sanitized in one run, a value that
  appeared in more than one of them (e.g. the same email in `users.json` and
  `license.json`) was redacted only in the first file processed and shipped in
  plaintext in the rest. Each structured file built its format-preserving
  scanner from its own discovery delta, so values already in the store from an
  earlier file were skipped. The `--profile` pipeline now runs a discovery
  pre-pass over all structured files before writing any output, then builds each
  file's scanner from the full store. Results are now independent of
  command-line order, and cross-file values are also caught in comments and
  unstructured regions of structured files.

## [0.13.1] - 2026-06-19

### Fixed

- **INI processor panic on invalid UTF-8** — a `=` followed by a non-UTF-8 byte
  could cause the delimiter-reconstruction logic to slice a multi-byte
  replacement character (`U+FFFD`, produced by lossy UTF-8 decoding) at a
  non-char-boundary, panicking. The slice is now boundary-checked and falls back
  to the default delimiter. Found by the `fuzz_ini` target.

### Security

- **MCP file path guards** now resolve symlinks and match the operator denylist
  against the canonical path. This closes an absolute-path bypass where a path
  like `/x/secrets/y` slipped past a `secrets/**` `SCOUR_SECRETS_MCP_FILES_DENYLIST`
  pattern (start-anchored glob), and prevents a symlink in an allowed directory
  from reaching `SCOUR_SECRETS_SECRETS_DIR` or a `.password` file.
- **MCP HTTP daemon** compares the bearer token in constant time (over SHA-256
  digests), removing a token timing/length oracle.

## [0.13.0] - 2026-06-12

### Added

- **`--quick PATTERN[,PATTERN…]` flag** — add one-off literal or regex patterns
  for the current run without creating or modifying a secrets file. Bare values
  are matched literally; prefix with `regex:` to enable regex matching, consistent
  with the `--allow` convention. Patterns are merged with any `--secrets-file` /
  `--app` patterns for the same run.

- **`balanced` and `aggressive` template presets** — two new presets for
  `scour-secrets template`. `balanced` produces a ready-to-edit YAML that mirrors the
  built-in runtime detection set (the same patterns activated by omitting
  `--secrets-file`). `aggressive` extends `balanced` with high-entropy block
  detection, bearer / authorization header patterns, and short container IDs.

- **Namespace `settings.yaml` in MCP** — per-namespace behavior defaults loaded
  from `$SCOUR_SECRETS_SECRETS_DIR/<namespace>/settings.yaml` alongside the existing
  secrets file and profile. Supports all scan-behavior flags (e.g. `fail_on_match`,
  `force_text`, `entropy_threshold`, `allow`, `exclude_path`). Per-call tool
  parameters always override namespace defaults.

- **`IniProcessor`** — new structured processor for INI / CFG files (`*.ini`,
  `*.cfg`). Handles `[section]` / `key = value` and `key: value` syntax,
  preserves comments and blank lines, and strips inline comments to prevent
  sensitive context leaking into output. Field rules use dot-path notation
  (`database.password`, `*`, `global_key`). Register with processor name
  `"ini"` in a profile.

- **Fuzz targets for `IniProcessor` and `XmlProcessor`** — `fuzz_ini` and
  `fuzz_xml` feed arbitrary bytes through the respective structured processors,
  covering malformed input, deeply nested elements, crafted entity references,
  binary content, and oversized values.

- **`CategoryAwareStrategy`** — new built-in [`Strategy`] implementation that
  delegates to the same category-aware formatters used by the CLI. Produces
  email-shaped, IP-shaped, JWT-shaped, etc. replacements identical in quality
  to `HmacGenerator`. Use it when you want full structured replacement behaviour
  through the `Strategy` / `StrategyGenerator` path.

- **`AllowlistResult` struct** — `AllowlistMatcher::new` and
  `AllowlistMatcher::new_case_sensitive` now return `AllowlistResult { matcher,
  warnings }` instead of a raw tuple. The struct is `#[must_use]`, so the
  compiler warns when the return value (and therefore `warnings`) is silently
  discarded. `warnings` includes failed `regex:` compilations (the pattern is
  **skipped**) and metacharacter hints.

- **`SecretsLoadResult` struct** — `StreamScanner::from_encrypted_secrets` and
  `StreamScanner::from_plaintext_secrets` now return
  `Result<SecretsLoadResult>` where `SecretsLoadResult` has named fields
  `scanner`, `warnings`, and `allow_patterns`. Previously the return type was
  an anonymous three-tuple. The struct is `#[must_use]` and its fields are
  documented. Re-exported from the crate root.

- **`StoreSnapshot` type** — `MappingStore::snapshot` now returns a
  `StoreSnapshot` newtype instead of a bare `usize`. `MappingStore::iter_since`
  accepts `StoreSnapshot`. This prevents accidentally passing an unrelated
  integer (a count, an index, a capacity) to `iter_since`. Use
  `StoreSnapshot::start()` (or `StoreSnapshot::default()`) to iterate all
  entries, replacing the former `iter_since(0)`.

### Removed

- **`scour-secrets guided` interactive subcommand** — removed. The pattern generation
  it provided is now covered by `scour-secrets template balanced` (exact runtime
  defaults, editable) and `scour-secrets template aggressive`. Removing it eliminates
  the `GuidedOptions` / `GuidedPreset` coupling between the wizard and the scanner
  defaults; `balanced_secret_entries()` in `scanner_builder` is now the single
  source of truth for the built-in detection set.

### Changed

- **`scour-secrets template` preset is now a positional argument** *(breaking)* —
  `scour-secrets template --preset k8s` becomes `scour-secrets template k8s`. Default
  preset changes from `generic` → `balanced`.

- **Project config format: `.scour-secrets.toml` → `.scour-secrets.yaml`** *(breaking)* —
  the per-project config file is now `.scour-secrets.yaml` instead of `.scour-secrets.toml`.
  Rename any existing `.scour-secrets.toml` files. The schema is unchanged; field names
  are identical in both formats.

- **Unified config schema across all three layers** — `~/.config/scour-secrets/settings.yaml`,
  `.scour-secrets.yaml`, and (MCP) `<namespace>/settings.yaml` now share a single
  `SanitizeConfig` struct covering all 30+ behavior flags. Previously, the global
  settings file and project config file had different, partial schemas. Lists
  (`app`, `allow`, `exclude_path`, `include_path`, `context_keywords`) are merged
  additively across layers; scalar flags follow lowest-wins precedence (global →
  project → namespace → per-call CLI flag).

- **LLM client hardened** — `send_prompt` now enforces: SSRF scheme check
  (http/https only, validated before the request is sent); 10 MiB SSE stream cap
  (returns an error if exceeded); ESC byte stripping from decoded content (prevents
  terminal control-sequence injection); bounded error-body read; separate connect
  timeout distinct from the read timeout.

- **`Strategy::replace` takes `category: &Category` as first argument** *(breaking)*
  — strategies can now produce category-aware output. The five built-in strategies
  that do not need category information ignore it via `_category`. Update any
  custom `Strategy` implementations by adding `_category: &Category` as the first
  parameter after `&self`.

- **`MappingStore::clear` now takes `&self`** *(breaking)* — previously
  `clear(&mut self)` was unusable on a shared `Arc<MappingStore>` (the typical
  pattern). The method now uses `DashMap::clear()` internally, which holds
  shard locks one at a time and triggers `ZeroizingString::drop` for every key.
  Callers that bound `let mut store` solely for `clear()` can drop the `mut`.

- **`MappingStore::snapshot` return type is `StoreSnapshot`** *(breaking)* —
  see the new `StoreSnapshot` type above.

- **`MappingStore::iter_since` parameter type is `StoreSnapshot`** *(breaking)*
  — see the new `StoreSnapshot` type above.

- **`AllowlistMatcher::new` / `new_case_sensitive` return `AllowlistResult`**
  *(breaking)* — callers that destructured the old tuple
  `let (matcher, warnings) = …` should change to
  `let AllowlistResult { matcher, warnings, .. } = …` or access fields
  directly (`.matcher`, `.warnings`).

- **`StreamScanner::from_encrypted_secrets` /
  `from_plaintext_secrets` return `Result<SecretsLoadResult>`** *(breaking)* —
  callers that destructured the old tuple `let (scanner, warnings, allow) = …?`
  should change to
  `let SecretsLoadResult { scanner, warnings, allow_patterns } = …?`.

### Internal

- Extracted `xorshift64_step` helper in `strategy.rs` — the three-line
  xorshift64 advance was previously inlined in both `RandomString::replace` and
  `PreserveLength::replace`.

- Extracted `normalize_keywords` and `line_first_hit` helpers in
  `log_context.rs` — the keyword pre-normalisation block and line hit-detection
  logic were previously duplicated between `extract_context` and
  `extract_context_reader`. The `extract_context_reader` loop also computed the
  same hit twice (once for the truncation check, once for the match path);
  these are now a single call.

- `MappingStore::Drop::drop` now delegates to `clear()` instead of duplicating
  the map teardown logic.

- Extracted `strip_terminal_escapes` and `process_sse_stream` from `send_prompt`
  in `llm_client.rs`. 7 new unit tests cover ESC stripping, multi-token SSE
  concatenation, `[DONE]` termination, non-data line skipping, and the stream
  byte-cap error path.

- 4 new `llm_endpoint_tests` integration tests exercise the full
  `--llm-endpoint` path via a self-contained mock HTTP server: correct SSE
  streaming, wrong-token 401 rejection, 500 error propagation, and ESC stripping
  end-to-end.

- 27 entropy unit tests (branch coverage 42 % → 97.7 %), 7 `looks_binary` /
  `merge_entropy_counts` tests, 10 `--quick` integration tests, 10 config /
  hooks env-var tests added in `tests/`.

- 3 new MCP namespace `settings.yaml` integration tests (94 total).

### Changed

- **Zero `unsafe` code across the entire codebase** — replaced the
  platform-specific `stdin_is_pipe` implementations (Unix `fstat`/`S_IFIFO` and
  a hand-rolled `GetFileType` FFI call on Windows) with `std::io::IsTerminal`,
  which is safe and cross-platform. `#![forbid(unsafe_code)]` is now enforced on
  both the library crate and the binary crate.

### Fixed

- **MCP `init` / `build_secrets` preset flag** — `toolInit` and
  `toolBuildSecrets` were invoking `scour-secrets template --preset <name>` (old flag
  syntax removed in v0.13.0); corrected to the positional form
  `scour-secrets template <name>`. The `balanced` and `aggressive` presets are also
  now included in the Zod schema and handler types for both tools.

## [0.12.0] - 2026-06-03

### Added

- **`scour-secrets-mcp` HTTP daemon mode** — `scour-secrets-mcp --http` binds to
  `127.0.0.1:6277` (default) and serves the MCP protocol over HTTP. Pass
  `--http <n>` to use a different port. Requires `SCOUR_SECRETS_MCP_HTTP_TOKEN` to be
  set; the server refuses to start without it.

- **Daemon auto-restart on session close** — the HTTP daemon now exits with code
  `0` when the MCP client sends a `DELETE /mcp` (clean disconnect). Service
  managers configured with `Restart=always` (systemd), `KeepAlive: true`
  (launchd), or `AppExit Default Restart` (NSSM) will automatically restart the
  daemon for the next connection. Systemd unit updated from `Restart=on-failure`
  to `Restart=always` + `RestartSec=1`.

- **Default HTTP port constant** — `DEFAULT_HTTP_PORT = 6277`. Port is validated
  at startup (1–65535, numeric); non-numeric or out-of-range values exit with a
  clear error message.

- **`build_secrets` overwrite guard** — calling `build_secrets` when the output
  file already exists now returns an `"already exists"` error instead of silently
  passing `--overwrite` to the CLI. Pass `"overwrite": true` explicitly to
  replace an existing file. This matches CLI behaviour.

- **NUL byte sanitization in `build_secrets`** — NUL bytes in entry labels and
  patterns are stripped before writing to the YAML output file.

- **87 tests in `mcp/test-direct.ts`** — new tests for default port, invalid
  port values, daemon exit on session close (exit code 0), and reconnect after
  restart.

### Changed

- **`test_pattern` exit-code-1 handling** — replaced a brittle stderr string
  match with a JSON parse attempt; the tool now correctly reports partial matches
  (some values match, some do not) without returning an error.

### Documentation

- Added VS Code (Copilot) coverage: `.copilotignore` soft guardrail, `mcp-remote`
  shim setup for service-user isolation, IDE setup section with on-demand stdio
  and daemon configs.
- Added VS Code row to the tool comparison table with accurate deny-mechanism
  status.
- Corrected service manager restart instructions: systemd `Restart=always` +
  `RestartSec=1`; added explanation of clean vs unclean disconnect behaviour.
- Added Codex daemon client config example.
- Security notes expanded: what the daemon logs, token handling, loopback-only
  binding.

## [0.11.0] - 2026-05-30

### Added

- **38 new unit tests across binary modules** — `sanitize.rs` (10 tests for
  `apply_settings_layer` and `apply_project_config_layer`), `crypto.rs` (7 tests
  for `read_password_file_contents` edge cases including LF/CRLF stripping,
  empty file, oversized file), `dispatch.rs` (5 tests for
  `save_discovered_secrets`), `hooks.rs` (11 tests for `sh_quote` and
  `build_hook_flags`), `config.rs` (5 tests for `find_project_config_from` and
  `load_project_config`).

### Changed

- **Binary split into modules** — `main.rs` has been refactored into dedicated
  modules: `cli_args.rs`, `commands.rs`, `crypto.rs`, `dispatch.rs`, `input.rs`,
  `run_header.rs`, `sanitize.rs`, `scanner_builder.rs`. `run_sanitize` is split
  into `load_run_resources` and `write_run_output` phases via `RunResources` and
  `OutputPhase` structs.

- **Removed hidden `--use-default` flag** — the flag was never documented and
  existed only for internal use by the MCP server. The CLI's existing
  "nothing specified → activate built-in defaults" behaviour is unchanged; no
  caller needs to change anything. The `use_default` parameter has also been
  removed from the MCP `scour-secrets` and `scan` tools for the same reason — omit
  all pattern sources and defaults activate automatically.

- **MCP agent instructions overhauled** — all 10 tool descriptions updated:
  `scour-secrets` leads with "MODIFIES content — run scan first to preview"; `scan`
  leads with "Read-only audit"; `test_pattern` WARNING moved to the first
  sentence; `strip_config_values` clarifies when to use it vs `scour-secrets`; `init`
  and `build_secrets` cross-reference each other; `list_apps`, `list_processors`,
  and `list_templates` each explain when to call them; `namespace` and `seed`
  descriptions include security guidance.

### Fixed

- **`atomic_write_private` for sensitive output files** — decrypted secrets
  written by `scour-secrets decrypt` and discovered secrets written by
  `save_discovered_secrets` now use a mode-0600 temp file (via
  `atomic_write_private`) so plaintext secrets are never world-readable, even
  briefly during the atomic rename window.

- **In-memory secrets wrapped in `Zeroizing<Vec<u8>>`** — secrets file bytes
  read into memory are now zeroed on drop, preventing plaintext secrets from
  lingering in heap memory after use.

- **`save_discovered_secrets` silent data loss fixed** — a stale YAML secrets
  file that failed to parse previously caused the operation to silently succeed
  with an empty pattern list (via `.unwrap_or_default()`). It now propagates the
  parse error instead.

- **MCP `buildSecretsJson` default kind was `"regex"` instead of `"literal"`**
  — when `kind` was omitted from an inline `patterns` entry, the JSON secrets
  file written to the temp dir used `kind: "regex"` while the Zod schema
  advertised `"literal"` as the default. Now consistent: omitting `kind` gives
  literal matching on both sides.

### Added

- **Datadog app bundle** (`datadog`) — covers `datadog.yaml` (API key, app key,
  proxy credentials, SNMP community strings, cluster agent token, Cloud Foundry
  credentials, per-subsystem intake URLs), legacy `datadog.conf` (INI-style,
  colon-delimited), and `conf.d/conf.yaml` integration check configs (host,
  username, password, token, TLS paths, AWS access/secret keys). Streaming
  patterns cover 32-char hex API keys, 40-char hex app keys, `DD_API_KEY=` env
  vars, proxy URLs with embedded credentials, and SNMP community strings.
  `field-name` signals at entropy thresholds 3.0 and 3.5 catch arbitrary
  credential fields in integration configs.

- **docker-compose list-form env var coverage** — a streaming regex in
  `apps/docker-compose/secrets.yaml` now covers the list form of `environment:`
  blocks (`- KEY=value` lines where the key contains `PASSWORD`, `SECRET`,
  `TOKEN`, `API_KEY`, `PRIVATE_KEY`, `ACCESS_KEY`, or `AUTH`). The structured
  profile already handled map-form env vars; this closes the remaining gap.

### Added

- **MCP `include_path` parameter on `scour-secrets` and `scan`** — mirrors the CLI's `--include-path` flag. Pass an array of glob patterns to restrict directory walks to only matching files (e.g. `["**/*.log", "**/*.conf"]`). Has no effect on explicitly named file arguments or archive entries. When both `include_path` and `exclude_path` match a file, exclusion wins.

- **`regex:<pattern>` allowlist syntax documented in MCP schemas** — the `allow` parameter on `scour-secrets` and `scan`, and the `patterns` parameter on `test_allowlist`, now document the `regex:<pattern>` prefix form for full regex matching alongside the existing exact-string and `*`-glob forms. The underlying CLI already supported this; the MCP schema descriptions and docs now surface it.

### Changed

- **Default archive nesting depth raised from 3 to 5** — `DEFAULT_ARCHIVE_DEPTH` in the Rust library and `--max-archive-depth` CLI default now allow five levels of nested archives before returning an error. The MCP server default (`SCOUR_SECRETS_MCP_MAX_ARCHIVE_DEPTH`) is updated to match. Use `--max-archive-depth` / `max_archive_depth` to override per-call; the hard cap remains 10.

### Fixed

- **MCP security hardening** — several issues in the TypeScript MCP server were addressed: `test_allowlist`, `list_apps`, and `init` now respect the `MAX_CONCURRENT = 4` concurrency limit (previously they bypassed it); `build_secrets` and `init` now call `validateFilesPath` on the output path to prevent writing to `.password` files or paths inside `SCOUR_SECRETS_SECRETS_DIR`; `label` and `category` fields in the YAML written by `build_secrets` are now double-quoted to prevent YAML injection; `allow`, `exclude_path`, `app`, `delimiter`, `comment_prefix`, and positional test values now reject inputs that start with `-` to prevent flag injection into the subprocess; `resolveNamespace` now uses the resolved (absolute) secrets dir path for consistent path comparison; the `llm_template` schema description was updated to include `review-security` as a valid built-in template; and the `context_keywords` description was corrected to reference `context_keywords_replace` (was `context_keywords_only`).

- **MCP archive output filename prediction for `.tar.gz` and `.tgz`** — `predictOutputName` in the MCP TypeScript layer now correctly mirrors the CLI's `default_archive_output` logic: archives use `{stem}.sanitized.{full-ext}` (e.g. `archive.sanitized.tar.gz`), not `{stem}-sanitized.{last-ext}` (the plain-file convention). `.tgz` inputs are also normalised to `.tar.gz` in the output name, matching the CLI. The collision-suffix function (`uniquifyName`) was fixed to treat `.tar.gz` as a compound extension so suffixes land before `.tar.gz` rather than before `.gz` alone.

- **`-o -` with file inputs now writes to stdout** — passing `-o -` (the
  conventional stdout sentinel) when the input was a file path caused the
  sanitized output to be written to a literal file named `-` in the working
  directory instead of standard output. Both the buffered structured path
  (`write_output`) and the streaming `AtomicFileWriter` path in
  `process_plain_file` now treat `-` as a stdout sentinel, matching the
  behaviour already supported for stdin.

- **GitHub Actions template expressions over-redacted** — `${{ secrets.X }}`
  expressions (using the `${{…}}` syntax) were being flagged by streaming
  patterns. Added `"${{*}}"` to the `apps/github-actions/secrets.yaml`
  allowlist so template references pass through unredacted.

- **CircleCI pipeline expressions over-redacted** — `<< parameters.X >>`
  expressions were being flagged by streaming patterns. Added `"<<*>>"` to the
  `apps/circleci/secrets.yaml` allowlist.

- **secrets.yaml for every built-in app** — all 21 apps now ship a secrets
  file. Apps with TruffleHog detectors get regex patterns sourced from those
  detectors (AWS AKIA key IDs, GitHub ghp_/gho_/ghs_ tokens, GitLab glpat-
  v2/v3, CircleCI CCIPAT_, Grafana glc_eyJ/glsa_, Heroku HRKU-AA, MongoDB and
  Redis connection URIs, Terraform Cloud .atlasv1. tokens, Splunk observability
  tokens, Docker auth config). Every secrets file includes app-specific
  `kind: allow` entries so the app name, official hostnames, and common local
  dev URIs are never flagged as sensitive.

- **13 new built-in app bundles** — ansible, aws-cli, circleci, elasticsearch,
  github-actions, grafana, heroku, laravel, mongodb, mysql, redis, splunk,
  terraform. Each profile targets only
  app-specific config filenames (e.g. `redis.conf`, `elasticsearch.yml`,
  `*.tfvars`) rather than broad globs. The nginx profile's `*.conf` include was
  tightened to `nginx.conf`, `conf.d/*.conf`, `sites-available/*`, and
  `sites-enabled/*`.

- **`scour-secrets apps edit <name>`** — copies a built-in app bundle's YAML files
  into `~/.config/scour-secrets/apps/<name>/` so they can be customised. The local
  copy automatically takes precedence over the compiled built-in (no extra
  flags needed). Re-running `edit` on an app that already has a user copy
  just prints the file paths. Reverting to the built-in: `scour-secrets apps
  remove <name> --yes`.

- **Built-in override indicator in `scour-secrets apps`** — when a built-in app has
  a user copy, the list now shows `(overridden by user copy)` next to its name.

- **`scour-secrets apps remove` works on built-in overrides** — previously the
  command refused to remove any app whose name matched a built-in; it now
  allows removal of user copies of built-ins and prints "Built-in 'X' is now
  active again." after removal.

- **JWT secret patterns** — `jwt_secret` and `jwt_key` (and camelCase variants
  `jwtSecret`, `jwtKey`) added to plaintext log scanning (`secret_kv` regex in
  `build_guided_entries`) and to the `apps/rails/profile.yaml` and
  `apps/kubernetes/profile.yaml` structured-config profiles.

### Fixed

- **`FakeIp` strategy now preserves input length** — previously `FakeIp::replace`
  always emitted a `10.x.x.x` address (variable length), so a 15-character input
  like `192.168.100.200` could produce a 12-character output. The implementation
  now preserves dots at their original positions and replaces every other character
  with a deterministic decimal digit, guaranteeing `output.len() == original.len()`
  for any input. The `10.0.0.0/8` range guarantee is removed; replacements are
  clearly synthetic (hash-derived digits) rather than routable-range constrained.

- **`--format jsonl` / `--format ndjson` rejected by CLI** — `jsonl` and `ndjson`
  were missing from `VALID_FORMATS` and from `format_to_ext`, so passing
  `--format jsonl` produced an "invalid format" error even though the JSONL
  processor was fully functional. Both are now accepted; MCP `format: "jsonl"`
  works correctly end-to-end.

- **Structured YAML/JSON/TOML output corrupted by key=value patterns** — the
  format-preserving double-pass scanner used by `--profile` included the
  built-in balanced `password_kv` / `secret_kv` patterns which match
  `key: value` as a unit. These patterns caused the YAML key (e.g. `password:`)
  to be lost from the output, producing lines like `  __SANITIZED_xxx__` instead
  of `  password: __SANITIZED_xxx__`. Fixed by adding
  `StreamScanner::for_structured_pass()` which filters out `_kv`-labelled patterns
  from the base scanner so only value-only patterns and profile-discovered literals
  are used in the structured pass.

## [0.8.0] — 2026-05-10

This is the **community preview release**. The public library API and CLI
interface are considered stable and breaking changes will be avoided, but may
occur in minor releases based on community feedback before 1.0.0. See the
[Stability section in README.md](README.md#stability) for the full stability
contract and MSRV policy.

### Added

- **`SecretEntry.values`** — new optional field in secrets files for compact
  multi-value `kind: allow` entries. A single entry with `values: [...]`
  replaces N separate single-pattern entries. Fully backward-compatible via
  `#[serde(default)]`; existing files require no changes.

- **Common allow patterns in built-in presets** — the `balanced`, `aggressive`,
  and guided-entry code paths now automatically allow common non-sensitive
  values: loopback IPs (`127.0.0.1`, `::1`), subnet masks, `localhost`,
  `example.{com,org,net}`, nil UUID, and localhost URLs. Reduces false
  positives out of the box.

- **`processor/limits.rs`** — single source of truth for all processor safety
  limits. Constants (`DEFAULT_ARCHIVE_DEPTH`, `YAML_INPUT_SIZE`, etc.) are now
  imported from one module instead of redefined per-processor.

- **`TreeNode` trait + `walk_tree` generic function** — shared tree-walker used
  by the JSON, YAML, and TOML processors. Eliminates ~150 lines of duplicated
  recursive walk code.

### Changed

- **`--update-secrets` replaced by `--no-structured-handoff`** — saving discovered
  field values to the secrets file is now the default when a profile is active
  (`--profile` or `--app` with a profile). Pass `--no-structured-handoff` to
  suppress the write. The old `--update-secrets` flag is removed.

- **Common allow patterns apply to `--profile` runs** — `--profile` now loads
  the same common non-sensitive allow patterns as `--default` and `--app`,
  so loopback IPs, `localhost`, `example.com`, etc. are not replaced.

- **`AllowlistMatcher` internals** — exact patterns are now stored in a
  `HashSet` for O(1) lookup; only glob patterns walk a `Vec`. No API change.

- **`DEFAULT_MAX_ARCHIVE_DEPTH` renamed to `DEFAULT_ARCHIVE_DEPTH`** —
  re-exported from `processor::limits`. The old name is removed; update any
  direct imports.

- **`format_char_class_lp` extraction in `generator.rs`** — `format_digits_lp`
  and `format_hex_digits_lp` are now thin wrappers around a shared helper.
  Outputs are identical to previous versions.

- **`scan_reader_with_progress` split into helpers** — the main scan loop now
  delegates per-window work to `process_committed_window` and pattern count
  folding to `fold_chunk_counts`. Behavior is unchanged.

### Fixed

- **`zeroize` on drop for `SecretEntry.values`** — the new `values` field is
  included in the `Drop` impl that zeros sensitive memory.

## [0.5.0] — 2026-05-05

### Added

- **`--default` flag** — scan without a secrets file using built-in balanced patterns. Covers API keys (AWS, GCP, GitHub, Stripe, Slack, OpenAI, Anthropic, HuggingFace, GitLab, SendGrid, npm), JWTs, emails, IPv4/IPv6, UUIDs, MAC addresses, PEM headers, password/secret key=value pairs, and credential URLs. Cannot be combined with `--secrets-file`.

- **`--app <APPS>` flag** — load built-in app bundles (comma-separated). Each bundle provides app-specific secrets patterns and a structured field profile. Additive with `--default`, `--secrets-file`, and `--profile`. Eight built-in bundles: `docker-compose`, `django`, `gitlab`, `kubernetes`, `nginx`, `postgresql`, `rails`, `spring-boot`.

- **`--allow <PATTERN>` flag** — suppress specific values from replacement (repeatable). Matched values pass through unchanged and are not recorded in the mapping store, so they will not propagate to other files in the same run. Supports exact strings and `*` glob wildcards (`*.internal`, `192.168.1.*`).

- **`kind: allow` in secrets files** — allowlist entries can be placed in the secrets file alongside `kind: regex` and `kind: literal` entries. Patterns support the same `*` glob syntax as `--allow`. Entries from the secrets file and `--allow` flags are merged at runtime.

- **`scour-secrets apps` subcommands** — `scour-secrets apps` now dispatches to four sub-subcommands:
  - `scour-secrets apps` (no subcommand) — list built-in and user-defined bundles.
  - `scour-secrets apps add <NAME> [--profile FILE] [--secrets FILE] [--overwrite]` — install a custom app bundle from local YAML files. Both files are validated before anything is written to disk.
  - `scour-secrets apps remove <NAME> [--yes]` — remove a custom app bundle. Built-in bundles are protected. Requires `--yes` to confirm.
  - `scour-secrets apps dir` — print the user apps directory (`$SCOUR_SECRETS_APPS_DIR` or `~/.config/scour-secrets/apps`).

- **`scour-secrets allow-test` subcommand** — test allowlist patterns against values before a full run. Accepts `--allow` patterns, positional values or stdin (one per line), and `--json` for machine-readable output. Shows which pattern matched each value and a summary count.

- **`scour-secrets template` subcommand** — generate a starter secrets template YAML for a preset use case (`generic`, `web`, `k8s`, `database`, `aws`). Output defaults to `secrets.template.<preset>.yaml`.

- **`AllowlistMatcher`** — new public type in `scour_secrets::allowlist`. Compiles `*`-glob and exact patterns; `is_allowed()` and `match_pattern()` methods; atomic seen-counter; regex-character warning on construction.

- **`AllowlistMatcher::match_pattern`** — returns the first matching pattern string (not just a bool), used by `allow-test` to show which pattern matched.

- **`MappingStore::new_with_allowlist`** — constructs a store with an injected `AllowlistMatcher`. Allowlist check happens inside `get_or_insert` before any replacement is recorded, so allowed values never enter the forward map or Phase 2 augmentation.

- **MCP: `use_default`, `app`, `allow` parameters** — `scour-secrets` and `scan` tools now expose all three new flags. `use_default` is validated in TypeScript before spawning the subprocess (conflicts with `secrets_file`, `namespace`, and `patterns` are caught early with a clear error message).

- **MCP: `test_allowlist` tool** — accepts `patterns: string[]` and `values: string[]`, delegates to `scour-secrets allow-test --json`, and returns structured match results.

- **`--strip-delimiter <DELIM>` flag** — sets the delimiter used to split key/value lines when `--strip-values` is active. Default: `=`. Use `--strip-delimiter :` for YAML-style or nginx-style configs. Requires `--strip-values`.

- **`--strip-comment-prefix <PREFIX>` flag** — sets the line prefix that marks a comment when `--strip-values` is active. Default: `#`. Requires `--strip-values`.

- **`--max-context-matches <N>` flag** — caps keyword matches captured per file when `--extract-context` is active. Default: `50`.

- **`--context-case-sensitive` flag** — makes keyword matching case-sensitive when `--extract-context` is active.

- **MCP server (`mcp/`)** — Deno-based MCP server wrapping the `scour-secrets` binary as a subprocess. Ships as a standalone binary for Linux x64, macOS x64, macOS arm64, and Windows. Tools: `scour-secrets`, `scan`, `strip_config_values`, `test_allowlist`, `list_processors`, `list_templates`.

- **MCP: `namespace` parameter** — per-namespace secrets resolution from `$SCOUR_SECRETS_SECRETS_DIR/<namespace>/`.

- **Test suites** — `tests/allow_test_cli_tests.rs` (11 tests), `tests/apps_cli_tests.rs` (19 tests), `tests/strip_values_cli_tests.rs` (6 tests); new unit tests for `AllowlistMatcher::match_pattern`, glob edge cases, `sanitize_zip_entry_name`, `parse_secrets` size cap, and `truncate_label` boundary.

### Fixed

- **Zip entry name traversal** — zip entry names are now sanitised on read: leading `/`, `./`, and `../` segments are stripped. A crafted archive with entry names like `../../etc/passwd` would previously propagate those names into the output zip; they are now normalised to safe relative paths.

- **Secrets file size cap** — `parse_secrets` now rejects inputs larger than 10 MiB before attempting deserialization, preventing OOM from accidentally passing a large binary or log file as a secrets file.

### Changed

- **`scour-secrets apps` is now a subcommand group** — previously `scour-secrets apps` was a bare list command. It now accepts `add`, `remove`, and `dir` sub-subcommands. The bare `scour-secrets apps` (no subcommand) still lists bundles.

- **`validate_app_name` error messages** — now name the specific invalid character rather than giving a generic character-class description.

- **`truncate_label` magic number replaced** — `31`/`32` replaced with `MAX_LABEL_CHARS = 32` constant.

## [0.4.0] — 2026-05-01

### Added

- **`--llm [TEMPLATE]` flag** — formats sanitized output as an LLM-ready prompt and writes it to stdout instead of a file. Built-in templates: `troubleshoot` (default) and `review-config`. A custom template file path can be provided instead. Sanitized content appears in `<content name="...">` blocks followed by a Sanitization Summary and (optionally) a `<notable_events>` section when used with `--extract-context`.

- **Validation: `--llm` conflicts** — `--llm` cannot be combined with `--output` (the prompt is the output) or `--dry-run` (no sanitized content to include). A nonexistent or non-file custom template path is also rejected with a clear error.

- **Unit tests for `--llm` helpers** — `resolve_llm_template`, `format_llm_prompt` (content blocks, sanitization summary, notable events, multiple entries), and `validate_args` for all `--llm` rejection cases.

- **Integration test suite: `tests/llm_tests.rs`** — end-to-end CLI coverage for `--llm`: validation rejections, template selection, prompt structure, secret sanitization in prompt, `--extract-context` integration, and no-write guarantee.

- **Integration test suite: `tests/extract_context_tests.rs`** — CLI coverage for `--extract-context` (report JSON output, `--context-lines` 0 and non-zero), `--context-keywords`, `--context-keywords-only`, and `--strip-values` (file and stdin paths).

- **Unit tests for `--strip-values` helpers** — `strip_values_from_text` preserves keys, comments, blank lines, section headers, and pass-through lines without a delimiter.

- **Unit tests for `validate_args`** — covers `--format`, `--log-format`, `--threads 0`, `--password` without `--encrypted-secrets`, known LLM templates, and all `--llm` rejection paths.

## [0.3.0] — 2026-04-29

### Added

- **`--profile <FILE>` flag** — enables structured field-level sanitization. A profile YAML or JSON file maps file extensions to processors and field rules (e.g. replace `*.password` with `custom:password` category). Profiles are evaluated before the streaming scanner.

- **Two-phase pipeline** — when `--profile` is supplied, profile-matched files are processed first (serially) to populate the replacement store with discovered field values. The streaming scanner used for all other files is then augmented with those values as literal patterns, so the same secret found in `config.yaml` is automatically replaced in `app.log` with the same replacement.

- **Format-preserving structured pass** — the structured processor populates the store with field-value mappings, then the original file bytes are scanned with a per-file scanner containing those literals. Comments, indentation, key ordering, blank lines, and quoting style are all preserved exactly.

- **`include` / `exclude` globs on `FileTypeProfile`** — profiles can now restrict which files they apply to beyond extension matching. `include` narrows to filenames matching at least one glob; `exclude` skips matching filenames. Patterns without a path separator are matched against both the filename and the full path.

- **Discovered-value persistence** (`--deterministic` + `--profile`) — when `--deterministic` is set alongside `--profile`, values discovered by the structured pass are appended to `--secrets-file` after the run (creating the file if absent, deduplicating if it exists). Subsequent runs against unstructured files load those patterns and produce consistent replacements.

- **`--deterministic` without `--encrypted-secrets`** — `--deterministic` can now be used with a plaintext secrets file. The password (via `SCOUR_SECRETS_PASSWORD`, `--password-file`, or `-p`) is used as the HMAC seed only; `--encrypted-secrets` is no longer required when using deterministic mode without an encrypted secrets file.

- **Archive structured discovery pre-pass** — archives in Phase 2 are opened once before the augmented scanner is built. Profile-matched entries inside the archive populate the store, so their values are included in the augmented scanner used for all Phase 2 processing.

- **`ScanPattern::Clone`** — `ScanPattern` now implements `Clone` (via the internally ref-counted `regex::bytes::Regex`).

- **`StreamScanner::with_extra_literals`** — builds an extended copy of a scanner with additional literal patterns appended. Used internally for per-file scanners in the structured pass.

- **`MappingStore::snapshot_keys`** — returns a `HashSet` of all current `(Category, original)` keys. Used to diff the store before and after structured processing to find newly discovered literals.

### Changed

- **Default secrets mode is now plaintext** — `scour-secrets` loads secrets files as
  plaintext JSON / YAML / TOML by default. Encrypted (AES-256-GCM) files now
  require the explicit `--encrypted-secrets` flag.
- **`--unencrypted-secrets` removed** — replaced by the inverse `--encrypted-secrets`
  flag. Scripts using `--unencrypted-secrets` must remove the flag (the default
  behaviour is now plaintext).
- **Password inputs require `--encrypted-secrets`** — supplying `--password`,
  `--password-file`, or the `SCOUR_SECRETS_PASSWORD` environment variable without
  `--encrypted-secrets` is now a hard error with a clear message.
- **`--password` / `-p` is now interactive** — The flag no longer accepts an
  inline value. When provided, it triggers a secure interactive password prompt
  (masked input via `rpassword`, no shell history or process listing exposure).
  Passing `--password VALUE` is rejected by the parser. In non-interactive
  contexts (no TTY) the flag returns a clear error and directs users to
  `--password-file` or `SCOUR_SECRETS_PASSWORD`.

## [0.2.0] — 2026-03-20

### Fixed

- **CLI panic on startup** — `required_unless_present = "command"` referenced
  a clap subcommand field that is not exposed as a named argument in clap 4.5,
  causing a debug assertion panic on every invocation. Replaced with manual
  validation after parsing.
- **`--unencrypted-secrets` still prompted for password** — password resolution
  via `rpassword` was called unconditionally, even when `--unencrypted-secrets`
  was set. Now skips password resolution entirely when the flag is present.
- **`--dry-run --report` showed zero matches for archives** — `ScanStats` from
  per-entry scanning were discarded (`_scan_stats`). Added
  `file_scan_stats: HashMap<String, ScanStats>` to `ArchiveStats` and
  aggregated per-entry scan results so reports reflect actual match counts.

### Changed

- **Consolidated `encrypt-secrets` into `scour-secrets` subcommands.** The separate
  `encrypt-secrets` binary has been removed. Use `scour-secrets encrypt <IN> <OUT>`
  and `scour-secrets decrypt <IN> <OUT>` instead. The default sanitize mode
  (`scour-secrets [INPUT]`) is unchanged and requires no subcommand.
- **Unified password handling** across all modes with a single resolution
  chain: `--password` flag → `--password-file` → `SCOUR_SECRETS_PASSWORD` env var
  → interactive prompt (masked via `rpassword`).
- **Removed `--secrets-key`** — use `--password` instead.
- **`OUTPUT` is now `--output` / `-o`** — Output path changed from a positional
  argument to a named flag. Usage: `scour-secrets data.log -s s.enc -o output.log`.
  Plain files still default to stdout; archives default to
  `<input>.sanitized.<ext>`.
- **Cross-platform support** — `nix` dependency is now Unix-only; password-file
  permission checks degrade gracefully on non-Unix platforms.

### Added

- **CLI smoke tests** — 15 unit tests in `src/bin/sanitize.rs` covering argument
  parsing, subcommand dispatch, short flags, stdin detection, and flag
  combinations. Prevents future clap derive regressions.
- **Stdin support** — When `INPUT` is omitted or set to `-`, `scour-secrets` reads
  from stdin. Enables Unix pipeline usage:
  `export SCOUR_SECRETS_PASSWORD="secret"; grep "error" log.txt | scour-secrets -s secrets.enc`.
  TTY detection prevents hanging when run interactively without input.
- **Short flags** — Common options now have short aliases: `-s` (secrets-file),
  `-p` (password), `-P` (password-file), `-o` (output), `-n` (dry-run),
  `-d` (deterministic), `-r` (report), `-f` (format).
- **`--format` / `-f` flag** — Force input format (`text`, `json`, `yaml`,
  `xml`, `csv`, `key-value`), overriding file-extension detection. Required
  for structured processing when reading from stdin.
- **`scour-secrets encrypt`** subcommand — encrypts a plaintext secrets file with
  AES-256-GCM (replaces the standalone `encrypt-secrets` binary).
- **`scour-secrets decrypt`** subcommand — decrypts an encrypted secrets file back
  to plaintext for editing, with optional format validation.
- **`--password <PW>`** flag — provides the password for the default
  scour-secrets mode. Also available in `encrypt` and `decrypt` subcommands.
- **`--password-file <PATH>`** flag — read the password from a file with
  strict Unix permissions enforcement (`0600` or `0400`). Avoids shell
  history and `/proc/<pid>/environ` exposure.
- **Interactive password prompt** — when no password is provided via flag,
  file, or env var, the user is prompted on the terminal with masked input
  (via the `rpassword` crate).

### Removed

- **`encrypt-secrets` binary** — functionality absorbed into
  `scour-secrets encrypt` and `scour-secrets decrypt`.

## [0.1.0] — 2026-03-19

### Added

- **Streaming scanner** with configurable chunk + overlap for bounded-memory
  processing of arbitrarily large files.
- **18 built-in categories**: email, name, phone, credit card, SSN, IPv4, IPv6,
  MAC address, hostname, container ID, UUID, JWT, auth token, file path,
  Windows SID, URL, AWS ARN, Azure resource ID, plus `custom:<tag>`.
- **Structured processors** for JSON, YAML, XML, CSV, and key-value formats
  that replace matched values while preserving document structure.
- **Archive support** for tar, tar.gz, and zip with entry-by-entry processing
  and metadata preservation (timestamps, permissions, uid/gid).
- **Deterministic mode** using HMAC-SHA256 seeded replacements — same seed and
  same input produce identical output across runs.
- **Random mode** (default) using CSPRNG with per-run dedup cache for
  consistency within a single run.
- **Length-preserving replacements** for all 18 built-in categories.
- **Encrypted secrets file** (AES-256-GCM with PBKDF2, 600 000 iterations) for
  storing detection patterns at rest.
- **Plaintext secrets** support with auto-detection (JSON, YAML, TOML).
- **`encrypt-secrets` CLI** (since removed — see 0.2.0) for converting
  plaintext secrets to encrypted form.
- **`scour-secrets` CLI** with `--dry-run`, `--fail-on-match`, `--report`,
  `--deterministic`, `--strict`, and streaming/structured processing options.
- **Regex hardening**: per-pattern automaton size limits (1 MiB), DFA size
  limits, and pattern count cap (10 000).
- **YAML alias bomb mitigation**: input size cap (64 MiB), node count cap
  (10 000 000), and recursion depth limit (128).
- **Memory bounds** for all structured processors (JSON/XML/CSV: 256 MiB;
  YAML: 64 MiB) with automatic fallback to streaming.
- **Atomic file writes** using temp-file + rename for crash safety.
- **Zeroization** of sensitive data (HMAC keys, secret entries, mapping store)
  on drop via the `zeroize` crate.
- **Graceful shutdown** on SIGINT with atomic flag.
- **JSON report output** (`--report`) with per-file and aggregate statistics.
- **Zero `unsafe` code** — entire crate uses safe Rust only.
- **290+ tests** including unit, integration, property-based (proptest), and
  4 fuzz targets.

[Unreleased]: https://github.com/kayelohbyte/scour-secrets/compare/v0.19.0...HEAD
[0.19.0]: https://github.com/kayelohbyte/scour-secrets/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/kayelohbyte/scour-secrets/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/kayelohbyte/scour-secrets/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/kayelohbyte/scour-secrets/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/kayelohbyte/scour-secrets/compare/v0.14.1...v0.15.0
[0.14.1]: https://github.com/kayelohbyte/scour-secrets/compare/v0.14.0...v0.14.1
[0.14.0]: https://github.com/kayelohbyte/scour-secrets/compare/v0.13.1...v0.14.0
[0.13.1]: https://github.com/kayelohbyte/scour-secrets/compare/v0.13.0...v0.13.1
[0.13.0]: https://github.com/kayelohbyte/scour-secrets/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/kayelohbyte/scour-secrets/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/kayelohbyte/scour-secrets/compare/v0.10.0...v0.11.0
[0.8.0]: https://github.com/kayelohbyte/scour-secrets/compare/v0.5.0...v0.8.0
[0.5.0]: https://github.com/kayelohbyte/scour-secrets/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/kayelohbyte/scour-secrets/releases/tag/v0.4.0
[0.3.0]: https://github.com/kayelohbyte/scour-secrets/releases/tag/v0.3.0
[0.2.0]: https://github.com/kayelohbyte/scour-secrets/releases/tag/v0.2.0
[0.1.0]: https://github.com/kayelohbyte/scour-secrets/releases/tag/v0.1.0
