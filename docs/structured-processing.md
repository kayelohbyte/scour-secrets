# Structured Processing

Structured processors parse a file's format (JSON, YAML, XML, CSV, key-value), walk its data structure, and replace only the values at field paths you specify — leaving keys, comments, formatting, and unmatched values untouched.

The streaming scanner treats files as raw bytes and replaces pattern matches wherever they appear. Structured processing is complementary: it targets *specific fields by name*, which reduces false positives and avoids touching unrelated values.

---

## Quick Start with `--profile`

Write a profile file describing which fields to sanitize, then pass it with `--profile`:

```yaml
# profile.yaml
- processor: yaml
  extensions: [".yaml", ".yml"]
  fields:
    - pattern: "*.password"
      category: "custom:password"
    - pattern: "*.username"
      category: email

- processor: json
  extensions: [".json"]
  fields:
    - pattern: "*.password"
      category: "custom:password"
    - pattern: "*.email"
      category: email
```

```bash
# --secrets-file is required when using --profile.
# The file can be empty on the first run — scour-secrets populates it with discovered
# literals automatically so Phase 2 can match them in logs and other files.
# (An encrypted secrets file works too: the write-back re-encrypts with the
#  same password. Plaintext JSON/YAML/TOML files keep their own format.)
scour-secrets config.yaml -s secrets.yaml --profile profile.yaml
```

Input:
```yaml
# Production database config
database:
  host: db.corp.com        # primary host
  username: alice@corp.com
  password: hunter2        # rotated monthly
  port: 5432
```

Output:
```yaml
# Production database config
database:
  host: db.corp.com        # primary host
  username: ab12@corp.com
  password: f3c9a1b8       # rotated monthly
  port: 5432
```

Comments, indentation, blank lines, and unmatched fields are preserved exactly. Only the values at matched field paths change.

---

## Without a Profile

JSON, YAML, TOML and env files (`.json`, `.yaml`, `.yml`, `.toml`, `.env`, `.env.*`, and stdin read with `-f json|yaml|toml|env`) are parsed even when no profile matches them. The same holds for archive entries. Two things follow:

- **Key-name check.** A value under a key such as `password`, `secret`, `token`, `api_key` or `credential` is replaced when its Shannon entropy reaches the key's threshold (3.0 bits/char for strong keywords, 3.5 for ambiguous ones). Turn this off with `--no-field-signal`.
- **Strict mode.** With `--strict`, a file that does not parse stops the run (exit 1, nothing written), just as a profile-matched file does. Without `--strict` it warns and is scanned as text.

The streaming scanner still runs over the parsed file, including its `password=…` and `api_key=…` patterns, so secrets inside other values (connection strings, command lines) and in comments are caught as in plain text. Fields under keys ending in `password`, `passwd` or `pwd` (values of 6 bytes or more) and `api_key`, `client_secret`, `secret_access_key` and the other credential names (16 bytes or more) are also replaced whole, even when they contain spaces.

Values found this way apply to their own file only: they are not discovered run-wide. Only a run with a configured profile writes values back to the secrets file, and that write-back saves every value the run mapped, these included. A configured or app-bundle profile that matches a file always takes precedence. `--force-text` skips parsing altogether. Other formats (XML, CSV, INI, `.conf`) are parsed only when a profile matches them.

---

## How the Two-Pass Pipeline Works

When `--profile` is supplied, every input goes through two passes:

```
Phase 1 — structured files (serial)
  ┌─────────────────────────────────────────────────────────────┐
  │  For each file matched by a profile:                         │
  │    1. Run structured processor → populate MappingStore       │
  │    2. Build a per-file scanner: base patterns + discovered   │
  │       literals from this file                                │
  │    3. Scan the ORIGINAL bytes with the per-file scanner      │
  │       (format is preserved exactly)                          │
  └─────────────────────────────────────────────────────────────┘
                          ↓
  Build augmented scanner: base patterns + ALL discovered literals

Phase 2 — everything else (parallel)
  ┌─────────────────────────────────────────────────────────────┐
  │  Plain text files, archives, and any file not matched by a  │
  │  profile are scanned with the augmented scanner.            │
  │  Values discovered in Phase 1 are found verbatim here too.  │
  └─────────────────────────────────────────────────────────────┘
```

**Cross-file propagation:** if Phase 1 finds `hunter2` as a password in `config.yaml`, the augmented scanner used in Phase 2 automatically replaces that same string in `app.log`, `backup.tar.gz`, or any other file — with the same replacement value.

```bash
# config.yaml has password: hunter2
# app.log contains "auth failed for hunter2"
scour-secrets config.yaml app.log --profile profile.yaml -s secrets.yaml

# Both files get the same replacement for "hunter2"
```

### Processing Order with `--profile`

When mixing stdin, profile-matched files, archives, and plain files in a single command, the execution order depends on whether `--profile` is active:

**Without `--profile`:**

1. Stdin (immediately, using base scanner)
2. All file targets in parallel (Phase 2 only; JSON, YAML, TOML and env files are still parsed — see [Without a Profile](#without-a-profile))

**With `--profile`:**

1. **Phase 1a — discovery pre-pass, serial, in command-line order** — plain files whose name matches at least one profile entry are parsed structurally to populate the mapping store with their field values. No output is written yet.
2. **Archive discovery pre-pass** — for each archive in the input set, a second read scans for profile-matched entries so their values are also recorded in the store.
3. **Augmented scanner is built** — base secrets patterns + all literals discovered from the Phase 1a files and the archive pre-pass.
4. **Phase 1b — structured output pass, serial** — the profile-matched files are re-processed and written, each building its format-preserving scanner from the **entire** store. Because discovery already saw every structured file, a value found in one config is redacted in all of them — including where it appears in comments or other unstructured regions of a structured file.
5. **Stdin** — processed with the fully-populated augmented scanner, so values from structured config files are replaced in piped input.
6. **Phase 2 — parallel** — archives and plain files not matched by any profile, also using the augmented scanner.

Deferring stdin until after discovery and the archive pre-pass is what makes this work correctly:

```bash
# config.yaml is discovered first (Phase 1a), seeding e.g. password: hunter2
# stdin is processed after, so "hunter2" is replaced in error.json too
cat error.json | scour-secrets config.yaml -s secrets.yaml --profile profile.yaml

# Without --profile, stdin runs first (no deferral needed — no discovery happens)
cat error.json | scour-secrets -s secrets.yaml
```

**Does command-line order matter?**

- **Without `--profile`:** No. All file targets run in parallel, and the mapping store's first-writer-wins semantics guarantee consistent replacements regardless of which file finishes first.
- **With `--profile`:** No. The discovery pre-pass populates the store from *all* structured files before any output is written, so the same value is redacted identically in every file. Command-line order only affects which file *first* adds a given value to the store, not whether — or to what — it is replaced.

```bash
# Phase 2 ordering never changes results — same replacements regardless of file order
scour-secrets a.log b.log c.log -s secrets.yaml   # identical result to c.log b.log a.log
```

---

## Format Preservation

The structured pass edits each matched value **at its exact byte span in the original file**, never re-serializing a parsed copy. This means:

- Comments are preserved
- Indentation style is preserved
- Key ordering is preserved
- Quoting style is preserved
- Blank lines are preserved

Because the edit targets the source bytes directly, a value that is **escaped in the source** — JSON `\/` or `\uXXXX`, XML entities (`a&lt;b`), CSV `""` doubling, or quoted/escaped YAML/TOML scalars — is redacted exactly where it appears and never leaks. (JSON/JSONL use `jiter`, YAML `saphyr-parser`, TOML `toml_edit`, XML `quick-xml`, CSV `csv-core` for byte spans.)

```yaml
# Before
server:
  host: "prod.example.com"  # primary
  port: 8080
  api_key: "sk-abc123"      # rotated weekly

# After (profile targets *.api_key)
server:
  host: "prod.example.com"  # primary
  port: 8080
  api_key: "sk-xyz789"      # rotated weekly
```

The streaming scanner then runs on that output to catch any remaining patterns from the secrets file — also byte-level, so formatting is maintained end-to-end.

---

## Profile File Format

A profile file is a YAML or JSON array of profile entries. Each entry selects a processor, one or more file extensions, optional include/exclude globs, and a list of field rules.

```yaml
- processor: yaml
  extensions: [".yaml", ".yml"]
  include: []       # optional: restrict to filenames matching these globs
  exclude: []       # optional: skip filenames matching these globs
  fields:
    - pattern: "*.password"
      category: "custom:password"
    - pattern: "database.host"
      category: hostname
  options: {}       # processor-specific options
```

### Profile Fields

| Field | Required | Default | Description |
|-------|----------|---------|-------------|
| `processor` | Yes | — | Processor name: `"json"`, `"yaml"`, `"xml"`, `"csv"`, `"key_value"`, `"toml"`, `"env"`, `"ini"`, `"log"`, `"jsonl"`, `"command_output"`, `"columns"`. |
| `extensions` | Yes | `[]` | File extensions this profile applies to (e.g. `[".json"]`). An empty list matches nothing. |
| `include` | No | `[]` | If non-empty, only files whose name matches at least one glob are processed. |
| `exclude` | No | `[]` | Files whose name matches any glob are excluded from structured processing. |
| `fields` | Yes | — | Array of field rules specifying which keys/paths to sanitize. |
| `options` | No | `{}` | Processor-specific options (e.g. delimiter, comment characters). |

### Include / Exclude Globs

Use `include` and `exclude` when you have multiple files with the same extension that need different treatment — for example, JSON config files and JSON log files:

```yaml
- processor: json
  extensions: [".json"]
  include: ["config*.json", "settings*.json"]   # only these
  fields:
    - pattern: "*.password"
      category: "custom:password"

- processor: json
  extensions: [".json"]
  exclude: ["config*.json", "settings*.json"]   # everything else
  fields:
    - pattern: "*"
      category: "custom:field"
```

**Pattern matching rules:**

- Patterns without a path separator are matched against both the filename and the full path.
- `*` matches any characters within a single path component.
- `**` matches across path separators.
- A file must match at least one `include` pattern (if any are set), and must not match any `exclude` pattern.

```yaml
# Only process files named config.json or config-prod.json:
include: ["config*.json"]

# Skip log-formatted JSON regardless of name:
exclude: ["*.log.json", "logs/**"]
```

---

## Field Rules

Each field rule specifies a key pattern to match and how to replace its value.

| Field | Required | Default | Description |
|-------|----------|---------|-------------|
| `pattern` | Yes | — | Key pattern to match (see pattern syntax below). |
| `category` | No | `"custom:field"` | Category for replacement generation. Accepts any built-in category or `custom:<tag>`. |
| `label` | No | — | Human-readable label for reporting and per-pattern hit counts. |
| `min_length` | No | — | Minimum byte length a value must reach before it is replaced. Values shorter than this threshold pass through unchanged. Use this with broad glob patterns like `*token*` or `*secret*` to avoid redacting obviously non-secret values such as `"false"`, `"0"`, or `"nil"`. A value of `8` is a reasonable default for token/password fields. |
| `sub_processor` | No | — | Processor name (`"yaml"`, `"json"`, `"toml"`, etc.) to use when the field's value is itself a structured document embedded as a string (e.g. YAML inside a Ruby heredoc). The parent processor extracts the value and delegates it to this processor. |
| `sub_fields` | No | `[]` | Field rules applied by `sub_processor` to the nested content. Ignored when `sub_processor` is absent. |

### Pattern Syntax

| Pattern | Matches |
|---------|---------|
| `"password"` | Exact key `password` at any depth |
| `"database.password"` | Exact dotted path `database.password` |
| `"*.password"` | Any key ending in `.password`, or `password` itself |
| `"db.*"` | Any key starting with `db.` |
| `"*password*"` | Any key containing `password` as a substring |
| `"*"` | Every field |

Patterns are matched against the full dot-separated key path (JSON/YAML), slash-separated path (XML), literal key string (key-value files), or command string (command-output files).

### `min_length` — Avoiding false positives with broad patterns

Broad patterns like `*token*` or `*secret*` can match short non-secret values (`"false"`, `"0"`, `"nil"`). Use `min_length` to skip values below a threshold:

```yaml
fields:
  - pattern: "*token*"
    category: auth_token
    min_length: 8      # skip values shorter than 8 bytes
  - pattern: "*password*"
    category: "custom:password"
    min_length: 8
```

### `sub_processor` — Nested structured content

When a field value is itself a structured document (e.g. YAML embedded as a string inside a Ruby config file, or a `printenv` block inside a command dump), use `sub_processor` to delegate it. Supported sub-processors: `yaml`, `json`, `toml`, `ini`, `env`, `log_line`.

```yaml
- processor: key_value
  extensions: [".rb"]
  include: ["gitlab.rb"]
  fields:
    - pattern: "*['ldap_servers']"
      sub_processor: yaml
      sub_fields:
        - pattern: "*.password"
          category: "custom:password"
          min_length: 8
        - pattern: "*.bind_dn"
          category: "custom:dn"
```

---

## Processor Reference

### YAML (`"yaml"`)

Parses YAML, walks the value tree with dot-separated paths. Arrays are traversed transparently — a rule for `users.email` matches `email` inside every object in the `users` array.

```yaml
# profile entry
- processor: yaml
  extensions: [".yaml", ".yml"]
  fields:
    - pattern: "*.password"
      category: "custom:password"
    - pattern: "*.email"
      category: email
    - pattern: "server.host"
      category: hostname
```

```yaml
# input
server:
  host: db.corp.com
  port: 5432
  credentials:
    password: hunter2

users:
  - email: alice@corp.com
  - email: bob@corp.com
```

```yaml
# output (original formatting preserved)
server:
  host: ab12345678  # hostname replacement
  port: 5432
  credentials:
    password: f3c9a1b8

users:
  - email: cd34@corp.com
  - email: ef56@corp.com
```

### JSON (`"json"`)

Same dot-separated path convention and array traversal as YAML.

Lenient JSON is accepted as a fallback: when strict parsing fails, the literal pass retries the document as JSON5 (comments, unquoted keys, trailing commas, single-quoted strings), so field rules still reach config files written by relaxed parsers — e.g. hand-edited Dataiku project `variables.json`. The format-preserving span-edit pass requires strict JSON; lenient files keep their original bytes and are redacted via the discovered-literal scan instead.

| Option | Default | Description |
|--------|---------|-------------|
| `compact` | `"false"` | Set to `"true"` for compact (single-line) output. |

```yaml
- processor: json
  extensions: [".json"]
  fields:
    - pattern: "*.password"
      category: "custom:password"
    - pattern: "*.email"
      category: email
  options:
    compact: "true"
```

### Key-Value (`"key_value"`)

Handles line-oriented `key = value` configuration files. Preserves blank lines, comments, indentation, and quoting style. Supports Ruby `gitlab.rb` bracket-notation keys (`gitlab_rails['smtp_password']`) and heredoc values delegated to a sub-processor.

| Option | Default | Description |
|--------|---------|-------------|
| `delimiter` | `"="` | Primary key-value separator string. |
| `secondary_delimiter` | *(none)* | Optional second delimiter tried when the primary delimiter's key does not match any field rule. Useful for files that mix two delimiter styles (e.g. `:` alongside `=`). |
| `comment_prefix` | `"#"` | Lines starting with this prefix (after leading whitespace) are preserved verbatim. |
| `value_strip_suffix` | *(none)* | Strip this suffix from a value before comparing and replacing. Useful for nginx-style lines that end with `;` (e.g. `proxy_pass http://secret/;`). |

```yaml
- processor: key_value
  extensions: [".conf", ".env"]
  fields:
    - pattern: "DB_PASSWORD"
      category: "custom:password"
    - pattern: "SMTP_USER"
      category: email
  options:
    delimiter: "="
    comment_prefix: "#"
```

```
# database settings
DB_HOST=db.corp.com
DB_PASSWORD=hunter2   →   DB_PASSWORD=f3c9a1b8
SMTP_USER=ops@corp.com →  SMTP_USER=ab12@corp.com
```

**Key path convention:** the full text to the left of the delimiter (trimmed). For files like `gitlab_rails['smtp_password'] = "value"`, the pattern is the full key string: `gitlab_rails['smtp_password']`.

### XML (`"xml"`)

Streaming XML parser. Preserves document structure, attributes, and non-matched content.

**Path convention:** slash-separated element paths (`database/password`). Attributes use `element/@attr` syntax.

```yaml
- processor: xml
  extensions: [".xml"]
  fields:
    - pattern: "config/database/password"
      category: "custom:password"
    - pattern: "config/smtp/@host"
      category: hostname
```

### CSV (`"csv"`)

Replaces values in specified columns by header name. Preserves the delimiter and row structure.

| Option | Default | Description |
|--------|---------|-------------|
| `delimiter` | `","` | Field delimiter (single ASCII character). Use `"\t"` for TSV. |
| `has_header` | `"true"` | When `"true"`, match by header name. When `"false"`, match by column index string (`"0"`, `"1"`, …). |

```yaml
- processor: csv
  extensions: [".csv"]
  fields:
    - pattern: "email"
      category: email
    - pattern: "ip_address"
      category: ipv4
```

### INI (`"ini"`)

Handles INI / CFG files: `[section]` headers, `key = value` and `key: value`
syntax, `#` and `;` comments, and inline comments. Comments and blank lines are
preserved verbatim. Inline comments are stripped from values before replacement
so sensitive content hidden after a `;` is caught.

Field patterns use dot-path notation: `section.key`, bare `key` (matches any
section), or `*` (all values in all sections).

```yaml
- processor: ini
  extensions: [".ini", ".cfg", ".conf"]
  fields:
    # Specific section + key:
    - pattern: "database.password"
      category: "custom:password"
    # Key in any section:
    - pattern: "api_key"
      category: auth_token
    # Every value in the [credentials] section:
    - pattern: "credentials.*"
      category: auth_token
    # Every value in every section:
    - pattern: "*"
      category: generic
```

Example input / output with the profile above:

```ini
[database]
host     = db.corp.internal    ; primary replica
password = s3cretpw            ; NEVER commit this

[credentials]
api_key = AKIA1234567890ABCDEF
token   = ghp_AbCdEfGhIjKlMnOp
```

After sanitization (keys and comments preserved, values replaced):

```ini
[database]
host     = db.corp.internal    ; primary replica
password = __SANITIZED_a1b2__  ; NEVER commit this

[credentials]
api_key = __SANITIZED_c3d4__
token   = __SANITIZED_e5f6__
```

### Command Output (`"command_output"`)

Handles the `> command` + output-block shape that vendor support dumps use
(Dataiku `diag.txt`, Elastic diagnostics, MongoDB `mdiag`, sosreport-style
files). A line starting with the prompt prefix opens a block: the rest of that
line is the *command string*, and the block runs until the next prompt line, a
separator line (four or more dashes), or end of input. Prompt lines,
separators, timestamps, and unmatched blocks are preserved byte-for-byte.

**Pattern convention:** field patterns are glob-matched against the command
string — `hostname*` matches `hostname --fqdn`.

- A rule **with** `sub_processor` delegates the block content to that
  processor with the rule's `sub_fields` — e.g. a `printenv` block to `env`.
- A rule **without** `sub_processor` treats the trimmed block as a single
  value and replaces it with the rule's category (fits single-line outputs
  like `hostname --fqdn`); surrounding blank lines survive.

| Option | Default | Description |
|--------|---------|-------------|
| `prompt_prefix` | `"> "` | Line prefix that opens a command block. |

```yaml
- processor: command_output
  extensions: [".txt"]
  include: ["diag.txt"]
  fields:
    - pattern: "hostname*"
      category: hostname
    - pattern: "printenv"
      sub_processor: env
      sub_fields:
        - pattern: "*PASSWORD*"
          category: "custom:password"
          min_length: 1
```

```
> hostname --fqdn
dss-prod-01.corp.example.com   →   ab12cd34ef56.corp.example.com

> printenv
DB_PASSWORD=hunter2            →   DB_PASSWORD=f3c9a1b8
HOME=/home/dataiku                 HOME=/home/dataiku
```

Values discovered here are auto-seeded into the streaming scanner like any
other profile discovery, so a hostname captured from `hostname --fqdn` is also
scrubbed where it appears bare in sibling files (`uname -a` lines, logs,
sysctl output).

### Columns (`"columns"`)

Handles whitespace-aligned, fixed-header command output — `ps aux`, `top -b`,
and similar listings that support bundles capture verbatim. Field patterns are
glob-matched against **header column names**; in every data row under the
header, the token at each matched column is replaced with the rule's category.

- The first line containing a rule-matched token becomes the header and fixes
  the column positions; a later matching line re-keys them (repeated `top -b`
  iterations).
- Lines before the first header and lines with fewer tokens than the header
  (`top` preamble, wrapped output) pass through unchanged.
- Set `min_length` deliberately: it is the practical guard that keeps short
  preamble tokens (`-`, counts) and service accounts (`git`) untouched.

```yaml
- processor: columns
  extensions: [""]
  include: ["ps", "top_cpu"]
  fields:
    - pattern: "USER"
      category: name
      min_length: 4
```

```
USER         PID COMMAND            USER         PID COMMAND
root           1 /sbin/init     →   root           1 /sbin/init
jdoeworth   1234 sshd: jdoe         Oakley As   1234 sshd: jdoe
```

Discovered usernames propagate like any other profile discovery, so a name
caught in the `ps` USER column is also scrubbed from `syslog`/`sshd` lines
that mention it bare.

---

## Deterministic Mode + Profile: Saving Discovered Values

When `--deterministic` is set alongside `--profile`, values found by the structured pass are saved to the secrets file after the run. On the next run those values are loaded as patterns so the streaming scanner finds them in unstructured files too.

```bash
# First run: config.yaml is processed structurally.
# Discovered values (e.g. "hunter2") are appended to secrets.yaml.
SCOUR_SECRETS_PASSWORD=secret scour-secrets config.yaml \
  --profile profile.yaml \
  --deterministic \
  --secrets-file secrets.yaml

# Second run against a log file: "hunter2" is now in secrets.yaml
# so the streaming scanner replaces it in app.log with the same value.
SCOUR_SECRETS_PASSWORD=secret scour-secrets app.log \
  --deterministic \
  --secrets-file secrets.yaml
```

A secrets file (or a `--discovered-file`, see below) is always required when using `--profile`. The file can be empty on the first run — `--deterministic` will create it if it does not yet exist.

The replacement value for any given input is determined solely by the password and the original string — not by the secrets file contents. This means:

- Same password + same original value = same replacement, always
- Adding new entries to the secrets file never changes existing replacements
- Running two separate files with the same password produces consistent replacements even if they're processed in separate invocations

```bash
# Separate runs, same password → consistent replacements across both outputs
SCOUR_SECRETS_PASSWORD=secret scour-secrets log-one.txt --deterministic -s secrets.yaml
SCOUR_SECRETS_PASSWORD=secret scour-secrets log-two.txt --deterministic -s secrets.yaml
# "hunter2" maps to the same replacement in both outputs
```

**Treat your secrets file like a schema:** only ever append; removing a pattern breaks coverage for that value in future runs. But be deliberate about *where* discovered values land before you version-control it — the write-back appends real secret values as `kind: literal` entries, so a plaintext secrets file that receives write-back must not be committed as-is.

### Keeping a shared secrets file immutable: `--discovered-file`

`--discovered-file` (or `discovered_file:` in `.scour-secrets.yaml`) splits the two roles the secrets file plays: the secrets file stays a read-only pattern source, and discovered values are written to a separate local plaintext overlay instead. The overlay is loaded as an additional pattern source on later runs, so discovery propagation works exactly as before — the shared file just never changes.

```bash
# patterns.yaml (committed, shared) is never modified; discoveries go to the
# gitignored overlay and are re-loaded on every subsequent run.
SCOUR_SECRETS_PASSWORD=secret scour-secrets config.yaml \
  --profile profile.yaml \
  --secrets-file patterns.yaml \
  --discovered-file .scour-secrets.local.yaml

# Later log run: "hunter2" was discovered above, lives in the overlay, and is
# replaced here with the same value.
SCOUR_SECRETS_PASSWORD=secret scour-secrets app.log \
  --secrets-file patterns.yaml \
  --discovered-file .scour-secrets.local.yaml
```

Values the shared file already records as `kind: literal` are never duplicated into the overlay, and an encrypted file at the handoff path is an error — the overlay is always plaintext (written `0600`). See [Team setup](cli-reference.md#team-setup) for the full committed-repo layout.

---

## Structured vs Streaming: When to Use Which

| | Structured (`--profile`) | Streaming (`--secrets-file` only) |
|---|---|---|
| **Targeting** | Replaces only matched field values by key path | Replaces pattern matches anywhere in the file |
| **Format** | Original formatting preserved exactly | Byte-level replacement, format preserved |
| **Setup** | Write a profile YAML with field rules | Add entries to secrets file |
| **False positives** | Lower — only targeted fields | Higher — any match anywhere |
| **Discovery** | Finds values in known fields even if not in secrets file | Only finds what's in the secrets file |
| **Best for** | Config files with known field names | Logs, arbitrary text, known secret values |

**Use both for defence in depth:**

```bash
# Structured pass targets known config fields.
# Streaming scanner catches those same values in logs.
scour-secrets config.yaml app.log --profile profile.yaml -s secrets.yaml
```

---

## Library API

```rust
use scour_secrets::category::Category;
use scour_secrets::generator::HmacGenerator;
use scour_secrets::processor::key_value::KeyValueProcessor;
use scour_secrets::processor::profile::{FieldRule, FileTypeProfile};
use scour_secrets::processor::Processor;
use scour_secrets::store::MappingStore;
use std::sync::Arc;

let generator = Arc::new(HmacGenerator::new([42u8; 32]));
let store = MappingStore::new(generator, None);

let profile = FileTypeProfile::new(
    "key_value",
    vec![
        FieldRule::new("server_config")
            .with_category(Category::Hostname),
        FieldRule::new("*.password")
            .with_category(Category::Custom("password".into())),
    ],
)
.with_extension(".conf")
.with_option("delimiter", "=")
.with_option("comment_prefix", "#");

let input = b"# Server settings\nserver_config = db.corp.com\nserver_port = 8080\ndb_password = hunter2\n";
let processor = KeyValueProcessor;
let output = processor.process(input, &profile, &store).unwrap();
// server_config and db_password replaced; server_port and comment preserved
```

### `FileTypeProfile` builder

```rust
let profile = FileTypeProfile::new("json", vec![
    FieldRule::new("*.password").with_category(Category::Custom("password".into())),
    FieldRule::new("*.email").with_category(Category::Email),
])
.with_extension(".json")
.with_include("config*.json")     // only files named config*.json
.with_exclude("*.log.json")       // skip log-formatted JSON
.with_option("compact", "false");
```

---

## Nested Archives

When processing archives with `--profile`, structured matching applies to individual entries inside the archive. A YAML config file inside a `.tar.gz` is processed structurally, and values it discovers are propagated to other entries in the same archive and to other files in the same run.

Single-file gzip streams get the same treatment whether they appear as an entry inside an archive or as a direct input: `config.json.gz` is decompressed (bounded, magic-checked), sanitized under its inner name — so the JSON processor and profile rules apply — and recompressed. Content behind a `.gz` name that is not valid gzip takes the raw streaming-scanner fallback, and `--force-text` keeps the raw byte-scan over the compressed stream.

Recursion is bounded by `--max-archive-depth` (default: 3, max: 10).
