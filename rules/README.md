# Axtopsy rules

Each file here describes one attack signature. Rules are data, not code: a rule can only match text, so loading someone else's rule cannot run anything.

## Write a rule in five steps

1. Copy [`_template.yml`](_template.yml) to `<id>.yml` in the folder of its main OWASP category. If none fits, create a folder with a clear name.
2. Fill in the fields.
3. Add at least two requests it must find and two similar ones it must not.
4. Check it:

   ```bash
   python3 axtopsy.py --test-rules
   ```

5. Open a pull request. The same check runs there automatically.

You can also keep a rule private. Save it anywhere, then test and use it with `--rules`:

```bash
python3 axtopsy.py --rules my_rules/ --test-rules
python3 axtopsy.py access.log --rules my_rules/
```

A rule loaded this way replaces the built-in rule that has the same `id`. `--disable-rule ID` turns a rule off, and `--list-rules` shows them all.

## Example

```yaml
id: logic_tampering
name: Negative price or quantity
author: sensei0x01
severity: medium
owasp: [A06]
cwe: 841
where: [url]
meaning: Someone sent a negative price or quantity, hoping for a discount or refund.
next_step: Check orders and payments from this address.

patterns:
  - '[?&](?:qty|quantity|amount|price|total|cost)=-\d'

tests:
  match:
    - '/cart?item=4&qty=-3'
    - '/pay?amount=-100'
  ignore:
    - '/cart?item=4&qty=3'
    - '/size?range=10-20'
```

## Fields

| Field | Needed | Meaning |
|---|---|---|
| `id` | Yes | Lower-case letters, digits and `_`. The file has the same name |
| `name` | Yes | Title shown in the report |
| `author` | For contributions | Your GitHub name |
| `severity` | Yes | `critical`, `high`, `medium` or `low`, for a request that got a 2xx answer |
| `where` | Yes | Where to look; see below |
| `patterns` | Yes | Regular expressions. A match on any one is a hit |
| `meaning` | Yes | What the sender tried to do, in plain words |
| `next_step` | Yes | What the analyst should check next |
| `tests` | For contributions | `match` and `ignore` examples |
| `owasp` | No | OWASP Top 10:2025 codes, main one first |
| `cwe` | No | CWE number |
| `cve` | No | CVE numbers, for a rule about a known flaw. See [cve/README.md](cve/README.md) |
| `method` | No | Only requests with one of these methods, such as `[PROPFIND]`. Not with `headers` |
| `status` | No | Only requests with one of these status codes, such as `[416]`. Not with `headers` |
| `mitre` | No | ATT&CK technique IDs. Leave it out if none fits |
| `sign_of_success` | No | When to mark a finding "May have worked"; see below |
| `only_if_answered` | No | `true`: no finding unless a request got a 2xx answer. For common probes that are only noise when they fail |
| `references` | No | Links to an advisory or write-up. They are for readers of the rule |

**`where`**

| Value | Text that is searched |
|---|---|
| `url` | Path and query after decoding. Up to three layers of URL encoding are removed, `+` becomes a space, and `/* comments */` become a space |
| `raw_url` | Path and query exactly as logged. Use it to find the encoding itself, such as `%252e` |
| `headers` | Referer and User-Agent, each decoded like `url` |

**`sign_of_success`**

| Value | Marked when |
|---|---|
| `answered` | A matching request got a 2xx answer. Use it only where that alone matters, such as a leaked file |
| `failed_then_answered` | Matching requests to a page failed, then one got a 2xx answer |

**Severity in the report:** it drops one level when no matching request got a 2xx answer. Low rules, and hits in headers, keep theirs.

## Patterns

- Patterns are Python regular expressions. Case is ignored, and `.` also matches line breaks.
- Always use 'single quotes'. Backslashes then need no doubling. Write a single quote inside the text twice: `''`.
- Put each idea on its own line instead of building one long pattern.
- Anchor them: `/server\.key(?=$|\?)` is better than `key`. Use `\b` around words.
- Limit repeats, as in `.{0,80}`. Nested repeats such as `(a+)+` can hang on hostile input, and the check rejects patterns that it finds slow.
- Named groups, inline flags and back-references are not supported.

## Test examples

In a rule with `method` or `status`, write each example as method, address and status: `'PROPFIND / 207'`.

- Write them as they appear in a log: path and query for `url` and `raw_url`, or the header value for a rule that only uses `headers`.
- Good `ignore` examples are near misses, such as a blog post about the attack.
- Remove real addresses, host names, tokens and personal data.
- Every rule is also tested against [`ordinary_requests.txt`](ordinary_requests.txt). If you find a false alarm, add the request there.

## File format

Rule files are YAML, so any editor can highlight them. To avoid a dependency, Axtopsy reads only the parts shown above: `name: value`, lists with `-`, short lists in `[brackets]`, single quotes and `#` comments. Anything else gives an error with the line number.

## ATT&CK data

`mitre_attack.json` lists the technique names and tactics of ATT&CK Enterprise v20.2, so that IDs can be checked offline. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. Keep [its license](mitre_attack_license.txt) with the file. MITRE ATT&CK is a registered trademark of The MITRE Corporation.
