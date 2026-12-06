# Supported Categories

Replacements are **length-preserving** by default — a replacement normally has the same byte count as the original match. Formatting characters (dots, dashes, colons, `@`) are preserved in place while variable portions are filled with deterministic hex digits or table-indexed names. This lets replacements drop into size-sensitive contexts (fixed-width columns, binary offsets, structured logs) without breaking alignment.

There are three exceptions:

- **`--randomize-length`** draws each replacement's length independently of the original, so the length no longer leaks.
- **Collisions widen.** Two different values of one category never share a replacement. When a value's replacement is already taken by another value, the store retries a few same-length candidates; if all of them are taken too, the value gets a longer `__SANITIZED_<16 hex>__` token instead. This only happens for short values with few possible same-length replacements (a one-digit phone number has only ten), so in practice it touches values of a few characters. Values that do not collide keep their usual same-length replacement.
- **Short values under `--deterministic`.** With `-d`, a value under 4 bytes always gets a `__SANITIZED_<16 hex>__` token derived from the key and the value alone, never a same-length one. Which value of a clashing pair the store sees first varies between parallel runs, so resolving clashes would make `-d` output vary; a 64-bit token needs no resolution. (`--randomize-length` draws lengths from bands wide enough not to need this.) Values of 4 bytes or more keep same-length replacements; a clash among those is rare, and if it happens which value widens can vary between parallel runs. Run with `--threads 1` when output must be identical even then: inputs are then processed in a fixed order.

**UTF-8 caveat.** Length preservation is guaranteed for ASCII input, which covers all real-world secrets (API keys, tokens, emails, IP addresses, UUIDs, etc.). If a matched value contains multi-byte UTF-8 characters, the replacement emits one ASCII byte per byte of the original, so byte length is preserved, but character count will differ. This edge case is not reachable through any built-in pattern because the scanner matches byte sequences that conform to ASCII-range formats; it can only arise if you write a custom pattern that explicitly targets non-ASCII content.

| Category | Replacement Strategy | Example (original → replacement) |
|----------|---------------------|-----------------------------------|
| `email` | Preserve domain; fill username with hex to match length | `alice@corp.com` → `a1b2c@corp.com` |
| `name` | Select synthetic name from hash-indexed table; truncate or pad to match length | `John Doe` → `Alex Ash` |
| `phone` | Preserve formatting characters (`+`, `-`, spaces); replace digits with deterministic digits | `+1-212-555-0100` → `+3-974-182-6305` |
| `ipv4` | Preserve dots; replace each digit with a deterministic digit (may produce octets > 255) | `192.168.1.1` → `837.042.9.3` |
| `ipv6` | Preserve colons and `::` structure; replace hex digits | `fd00:abcd::1` → `e2a7:93f1::8` |
| `mac_address` | Preserve `:` or `-` separators; replace hex digits | `AA:BB:CC:DD:EE:FF` → `3f:a7:92:c1:8e:d4` |
| `hostname` | Keep at most the final two labels (one for a two-label name, none if the last label is numeric); fill the rest with hex to match length | `db01.corp.example.com` → `1dd4dbf20.example.com` |
| `container_id` | Replace hex digits deterministically | `a1b2c3d4e5f6` → `3fa792c18ed4` |
| `uuid` | Preserve `-` dashes; replace hex digits | `550e8400-e29b-41d4-a716-446655440000` → `3fa79c12-8ed4-b1a7-290c-e18d43fa7b92` |
| `jwt` | Preserve `.` separators; replace base64url characters | `eyJhbG.eyJzdW.SflKxw` → `Rk3pA7.x9Qm2B.Hn4dYc` |
| `auth_token` | `__SANITIZED_<hex>__` wrapper (same as custom) | `ghp_abc123secrettoken` → `__SANITIZED_3fa7__` (21 chars) |
| `credit_card` | Preserve dashes/spaces; replace digits with deterministic digits | `4111-1111-1111-1111` → `8370-4293-6152-8074` |
| `ssn` | Preserve dashes; force first 3 digits to `000` (clearly synthetic); fill rest with deterministic digits | `123-45-6789` → `000-83-7042` |
| `file_path` | Preserve `/`, `\`, and file extension; replace segment content with hex | `/home/jsmith/config.yaml` → `/3fa7/92c18e/d43fa7.yaml` |
| `windows_sid` | Preserve `S-` prefix and `-` separators; replace digit groups | `S-1-5-21-3623811015` → `S-3-7-92-1843fa792c` |
| `url` | Preserve scheme and structural characters (`://`, `/`, `?`, `=`, `&`, `#`); replace content | `https://internal.corp.com/api` → `https://3fa792c18ed4.3fa.792/c18` |
| `aws_arn` | Preserve `:` and `/` separators; replace content segments with hex | `arn:aws:iam::123456789012:user/admin` → `arn:3fa:792::c18ed43fa792:3fa7/92c18` |
| `azure_resource_id` | Preserve `/` separators and well-known segment names (`subscriptions`, `resourceGroups`, `providers`); replace variable segments | `/subscriptions/550e8400/resourceGroups/rg-prod` → `/subscriptions/3fa792c1/resourceGroups/8ed43fa7` |
| `custom:<tag>` | `__SANITIZED_<hex>__` wrapper, padded/truncated to match length; short inputs use bare hex | `sk-proj-abc123secret` → `__SANITIZED_a1b2__` (20 chars) |

### Hostnames keep their domain

A `hostname` replacement keeps the final two labels, the organisation and
its top-level domain, and replaces the rest: `db01.corp.example.com`
becomes `1dd4dbf20.example.com`. The middle labels (a tenant, an
environment, a region) are replaced, because they often identify more than
the domain does. A two-label name such as `db01.internal` keeps only
`.internal`, a single label keeps nothing, and a name whose last label is
all digits keeps nothing, since it is probably part of an IP address.

The output stays plausible and still groups hosts by organisation, which is
what log analysis usually needs. The cost is that the organisation's domain
stays visible. If that domain is itself sensitive, give the pattern that
finds the hostname a `custom:` category in your secrets file: a custom
replacement covers the whole value. This default is part of the 1.x output
format (see [STABILITY.md](../STABILITY.md)).

## Adding Custom Categories

Any category string that does not match a built-in name is treated as a custom category. Use the `custom:<tag>` prefix convention:

```json
{
  "pattern": "internal_project_code_[A-Z0-9]+",
  "kind": "regex",
  "category": "custom:project_code",
  "label": "project_code"
}
```

Custom categories produce replacements in the format `__SANITIZED_<hex>__`, where the hex portion is sized so the total replacement length matches the original. Custom categories and `auth_token` share one HMAC domain: the same secret under `custom:password`, `custom:project_code` or `auth_token` gets the same replacement, so a password found by a field rule and by a `password=` pattern stays one token. Format-bearing categories (email, hostname, IP, …) each keep their own domain. For originals shorter than 14 characters (the `__SANITIZED_` + `__` overhead), bare hex is used instead.

Category strings without the `custom:` prefix that do not match a built-in name (`email`, `name`, `phone`, `ipv4`, `ipv6`, `credit_card`, `ssn`, `hostname`, `mac_address`, `container_id`, `uuid`, `jwt`, `auth_token`, `file_path`, `windows_sid`, `url`, `aws_arn`, `azure_resource_id`) are also routed to the custom formatter.
