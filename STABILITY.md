# Stability policy

From 1.0, scour-secrets follows [Semantic Versioning](https://semver.org/).
This page says what each part of the version promises, for each surface
you can build on.

- A **major** release (2.0) may break anything listed here.
- A **minor** release (1.1) only adds: new flags, fields, rules or APIs.
  Anything it changes in behaviour is called out in the
  [changelog](CHANGELOG.md).
- A **patch** release (1.0.1) fixes bugs. It does not change any surface
  below, except to make it do what this page and the docs already say.

A fix that stops a secret from leaking ships in whatever release comes
next, even if it changes output.

## Covered

### Command line

- **Subcommands, flags and their values.** Removing or renaming one, or
  changing what it does, needs a major release. Adding one is minor.
- **Exit codes:**

  | Code | Meaning |
  |------|---------|
  | `0` | Success; no matches (or matches were replaced). |
  | `1` | Error, including a usage error such as an unknown flag. `test-pattern` and `test-allow` also exit 1 when a value does not match. |
  | `2` | Matches found, with `--fail-on-match` or `scan`. |
  | `130` | Interrupted. |

- **Environment variables** documented in the [CLI reference](docs/cli-reference.md)
  (`SCOUR_SECRETS_*`).

### Files you write

- **Settings and config files**: `settings.yaml`, `.scour-secrets.yaml`, and
  their keys.
- **Secrets files**: the plaintext format (JSON, YAML, TOML) and the
  encrypted format. Encrypted files carry a version byte. A newer release
  always reads files written by an older 1.x release.
- **Profiles and app bundles**: the profile schema and the bundle layout
  (`apps/<name>/`).

### Output

- **Sanitized content.** Format preservation (length, structure,
  quoting) is covered, and so is the shape of each category's
  replacement, such as a hostname keeping its domain (see
  [categories](docs/categories.md)). Which values get replaced is not:
  see [Not covered](#not-covered).
- **Deterministic replacements.** Under `-d`, the same input, key and
  salt give the same output on every machine and OS, and for every thread
  count. The one exception is two values of 4 or more bytes that clash on
  one replacement, which is rare: which of them widens can vary between
  parallel runs, and `--threads 1` removes that (see
  [categories](docs/categories.md)).
  - A patch release never changes a deterministic replacement.
  - A minor release may change one only for a reason the changelog
    states, such as a new detection rule.
- **Report JSON and `--findings` lines.** These carry `schema_version`
  and are described by the JSON Schemas in [`docs/schemas/`](docs/schemas/).
  - A minor release may add fields; consumers should ignore fields they
    do not know.
  - Removing a field, renaming one, or changing its meaning bumps
    `schema_version`, and only in a major release.
  - Files are listed in sorted order, so the output does not depend on
    the thread count.
- **SARIF** follows SARIF 2.1.0. Rule ids are the pattern labels.

### Library (`scour_secrets` crate)

- **The public API is the crate root, `scour_secrets::*`.** CI checks
  each change with [`cargo-semver-checks`](https://github.com/obi1kenobi/cargo-semver-checks).
- **Not covered:** `scour_secrets::__internal`, which is hidden from the
  docs. It is shared with the binary and the tests, and may change in any
  release.
- **`#[non_exhaustive]` types.** Many structs and enums are marked
  `#[non_exhaustive]`, so adding a field or a variant is not a breaking
  change. Build them with their constructors and `with_*` builders.

### MCP server

- **Tool names, their parameters, and the shape of their results.**
  Adding a tool or an optional parameter is minor.

## Not covered

- **What gets detected.** Built-in rules, the gitleaks pack and app
  bundles improve in minor releases. A new rule can replace a value that
  an older release left alone.
- **Human-facing text.** Help text, log lines, progress output, the
  stderr summary, the HTML report and error messages may change in any
  release. Parse the JSON outputs instead.
- **Random (non-`-d`) replacements.** They differ on every run by design.
- **Performance and resource use.** Defaults for limits, chunk sizes and
  thread counts may be tuned in any release.
- **The minimum supported Rust version.** It may rise in a minor release,
  and the changelog says so.
