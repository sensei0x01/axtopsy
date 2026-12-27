<img src="docs/logo.svg" alt="Axtopsy logo" width="96">

# Axtopsy

**An autopsy for your web access logs.**

Axtopsy is a forensic triage tool for web server access logs. Point it at Apache, Nginx, IIS, AWS load balancer, Node.js or JSON logs and it reports who sent what, when attacks started and ended, whether they may have worked, and what to check next. Findings are mapped to [MITRE ATT&CK](https://attack.mitre.org/) and the [OWASP Top 10:2025](https://owasp.org/Top10/2025/).

It needs only Python, with no dependencies, and its attack signatures are [simple rule files](rules/README.md) that anyone can add to. It works offline, apart from optional [IP reputation](#ip-reputation) lookups, and never writes to the evidence files.

![HTML report overview, listing the findings to check first](docs/screenshot.png)

Open [`examples/sample_report.html`](examples/sample_report.html) in a browser (download it first, because GitHub shows only its source) to explore a full report made from synthetic logs.

## Contents

- [Features](#features)
- [Install](#install)
- [Quick start](#quick-start)
- [Supported logs](#supported-logs)
- [Options](#options)
- [Reports](#reports)
- [What it detects](#what-it-detects)
- [How to read the findings](#how-to-read-the-findings)
- [Limitations](#limitations)
- [Performance](#performance)
- [Repository layout](#repository-layout)
- [Contributing](#contributing)
- [License](#license)

## Features

- **Client profiles:** request counts per IP, first and last seen, status codes, peak rate, and User-Agents mapped to IPs in both directions.
- **Fuzzing sessions:** start, end, rate, tool name, what was tried, which answers stood out, and whether the client came back to what it found.
- **Login attacks:** brute force from one address, and password spraying or credential stuffing from many.
- **Attack signatures:** 70 rules, applied after undoing up to three layers of URL encoding.
- **Known CVEs:** 38 rules for 50 CVEs in Apache, IIS, nginx and PHP, including NemesIIS and NGINX Rift. A [catalogue](rules/cve/README.md) lists 496 known CVEs from 2011 to 2026 and says why the others cannot be seen in an access log.
- **OWASP Top 10:2025 summary:** findings per category, with a plain statement of what an access log cannot show.
- **MITRE ATT&CK mapping:** technique IDs on each finding where one fits, and a summary by tactic.
- **Plain-language guidance:** what each finding means and what to check next.
- **Attack stories:** the actions of each suspicious address, in order.
- **Evidence handling:** SHA-256 of every input file, `file:line` references, unparsed lines, gaps in time and clock jumps.
- **Three report formats:** HTML for people, JSON and XML for other tools.

## Install

You need Python 3.8 or newer. There is nothing else to install. On Windows, type `py` or `python` where the examples say `python3`.

```bash
git clone https://github.com/sensei0x01/axtopsy.git
cd axtopsy
python3 axtopsy.py --help
```

On an isolated forensic workstation, copy `axtopsy.py` and the `rules` folder, and keep them side by side.

To get an `axtopsy` command that works from any folder, install it from the repository:

```bash
pip install .
axtopsy access.log
```

## Quick start

```bash
# One file; writes HTML, JSON, XML and a CSV timeline to ./axtopsy_report
python3 axtopsy.py access.log

# A whole folder, including rotated .gz files
python3 axtopsy.py /evidence/nginx/ -o case42 --case "Case 42" --examiner "A. Analyst"

# Only HTML and JSON, for a time window (UTC)
python3 axtopsy.py access.log -f html,json --from 2026-12-01 --to 2026-12-03T12:00

# Follow one network, or leave out your own monitoring
python3 axtopsy.py access.log --ip 203.0.113.0/24
python3 axtopsy.py access.log --exclude-ip 10.0.0.5

# Server behind a proxy or load balancer; name proxies that have a public address
python3 axtopsy.py access.log --xff
python3 axtopsy.py access.log --xff --trusted-proxy 203.0.113.0/24

# One site of a server that hosts several
python3 axtopsy.py access.log --site shop.example
```

A summary is printed to the terminal, and the reports are saved in the output folder. Each run gets its own file names, so no report is overwritten:

| Run | File name |
|---|---|
| `--case "Case 42"` | `Case_42_20261226T181219Z.html` |
| No case name | `report_20261226T181219Z.html` |

The time is when the report was created, in UTC (`Z`). Spaces and characters that Windows does not allow in file names become `_`.

## Supported logs

| Format | Notes |
|---|---|
| Apache and Nginx, common and combined | Also with a virtual host, or a syslog, Docker or Kubernetes prefix, in front |
| IIS W3C Extended | Reads the `#Fields` header, and falls back to the IIS default fields if it is missing. Keeps the site, substatus and time taken |
| AWS load balancers | Application and Classic |
| JSON lines | One object per line, with common field names such as `remote_addr`, `time_iso8601`, `request` and `status`. Includes Caddy, Cloudflare, Azure Application Gateway and Google Cloud |
| Node.js and similar | Lines with an ISO or Apache-style time, a client address, a status and a request such as `"GET /path"`, in any order |
| Anything else | Describe the line with `--regex` |

The format is detected line by line. Plain, `.gz`, `.bz2` and `.xz` files and UTF-16 text all work, recognised from the content instead of the file extension. Unpack `.zip` archives first.

When you pass a folder, it is searched recursively for files whose names look like access logs. Error logs are skipped, and the report lists skipped files. Name a file directly to include it anyway. A file with the same content as an earlier one, compressed or not, is read once, so hits are not counted twice. If two different files share many entries, the report warns you.

### Logs from behind a proxy

Without `--xff`, every request seems to come from the proxy. The report warns you when one internal address sent most of the traffic.

A visitor can put anything into `X-Forwarded-For`, and each proxy adds the address it saw at the end. So `--xff` reads the list from the right, past the proxies it trusts, and takes the first other address. Internal addresses are trusted. Name a CDN or proxy that has a public address with `--trusted-proxy`; otherwise its header is ignored and the report says so. Each listed request keeps the connection address and the full chain.

This is only as reliable as the proxy: one that passes the header on without adding the real address cannot be recognised.

### Custom formats

`--regex` takes a Python pattern with named groups. `ip` and `ts` are required, plus either `request` or both `method` and `uri`. Optional groups are `status`, `size`, `ref`, `ua`, `user` and `xff`.

For a line such as `2026-12-24 05:00:00|203.0.113.20|GET /index.html HTTP/1.1|200`:

```bash
python3 axtopsy.py custom.log \
  --regex '^(?P<ts>[^|]+)\|(?P<ip>[^|]+)\|(?P<request>[^|]+)\|(?P<status>\d+)'
```

### Time zones

All report times are UTC. Offsets in the log are applied automatically. Timestamps without an offset, IIS included, are read as UTC. If yours are in local time, set the offset:

```bash
python3 axtopsy.py u_ex261224.log --assume-offset=+02:00
```

### IP reputation

The **IP addresses** table has a Reputation column. It needs a source, and you can use both:

```bash
# Offline: any text file with one address or network per line, such as a block list you downloaded
python3 axtopsy.py access.log --bad-ips blocklist.txt

# Online: AbuseIPDB
python3 axtopsy.py access.log --abuseipdb
```

`--abuseipdb` needs a free API key from [abuseipdb.com](https://www.abuseipdb.com/) in the environment variable `ABUSEIPDB_KEY`. In PowerShell use `$env:ABUSEIPDB_KEY = "your key"`, in Command Prompt `set ABUSEIPDB_KEY=your key`, and in Linux or macOS `export ABUSEIPDB_KEY="your key"`. The key is never written to the report.

**This sends the external addresses in your log to AbuseIPDB.** Check first that your case allows it. Internal addresses are never sent. The worst addresses are looked up first, up to `--max-lookups`.

| Reputation | Meaning |
|---|---|
| Malicious | AbuseIPDB score of 75% or more |
| Listed | On one of your lists |
| Suspicious | AbuseIPDB score of 25% to 74% |
| Reported | Some reports, but a score under 25% |
| No reports | Checked, and nothing was found. This does not mean that it is safe |
| Not checked | No source was used, or the lookup failed |
| Internal | A private address, which has no public reputation |

Reputation shows how an address is known when the report is made. It does not change the severity of any finding.

## Options

| Option | Default | Meaning |
|---|---|---|
| `-o`, `--output` | `axtopsy_report` | Output folder |
| `-f`, `--format` | `all` | `html`, `json`, `xml`, `csv` or `all`, separated by commas |
| `--case`, `--examiner` | empty | Case name (used as the report title) and examiner name |
| **Scope** | | |
| `--from`, `--to` | none | Time window in UTC |
| `--ip`, `--exclude-ip` | none | Keep or leave out an address or network. Can be repeated |
| `--site` | none | Keep one site, if the log names it. Can be repeated |
| **Parsing** | | |
| `--xff` | off | Take the client address from `X-Forwarded-For`; see [below](#logs-from-behind-a-proxy) |
| `--trusted-proxy` | none | With `--xff`: a proxy that has a public address. Can be repeated |
| `--assume-offset` | `+00:00` | Time zone for timestamps that have none |
| `--regex` | none | Custom line pattern |
| **IP reputation** | | |
| `--bad-ips` | none | Block list with one address or network per line. Can be repeated |
| `--abuseipdb` | off | Look up external addresses at AbuseIPDB |
| `--max-lookups` | 100 | Most addresses to look up |
| **Rules** | | |
| `--rules` | none | Also load this rule file or folder. Can be repeated |
| `--disable-rule` | none | Turn a rule off by its ID. Can be repeated |
| `--list-rules` | | Show all rules and exit |
| `--test-rules` | | Check all rules against their examples and exit |
| **Thresholds** | | |
| `--fuzz-min` | 20 | Errors or payloads that make a fuzzing session |
| `--fuzz-gap` | 120 | Seconds of silence that end a fuzzing session |
| `--brute-min` | 10 | Login attempts that make a brute force |
| `--brute-gap` | 300 | Seconds of silence that end a login attack |
| `--id-min` | 30 | Object IDs that count as reading in sequence |
| `--spray-ips` | 10 | Addresses that make password spraying |
| `--rate` | 300 | Requests per minute reported as high |
| `--ua-rotation` | 10 | User-Agents from one address worth a finding |
| `--gap-hours` | 6 | Hours without entries reported as a gap |
| **Report size** | | |
| `--max-events` | 20000 | Attack requests listed in JSON and XML |
| `--html-rows` | 500 | Rows per HTML table |

## Reports

**HTML** is a single file that loads nothing from the network. It has six tabs:

| Tab | What it answers |
|---|---|
| Overview | What should I check first, when did it happen, and what did each address do? |
| Findings | What does each finding mean, what should I check next, and which requests show it? |
| MITRE and OWASP | Which techniques and categories were seen, and what can the log not show? |
| Attack details | Fuzzing sessions, login attacks and signature hits in full |
| Traffic | IP addresses, User-Agents, paths, methods and users |
| Evidence | File hashes, gaps, unparsed lines and run settings |

Click an IP address to filter the whole report by it, or a code such as `T1190` or `A05` to see its findings. Click a column heading to sort. The tabs show how many matches each one holds.

**Save report as PDF** in the side menu makes a separate document that can be passed on to managers. It starts with a management summary: status, what happened, possible impact and what is not known. Then come recommended actions with space for an owner and a date, the sequence of events, the findings in detail, the addresses involved, and appendices with MITRE ATT&CK, OWASP and the evidence hashes. It always covers the whole report, whatever filter is set on the screen.

Change the two times at the top to show only what was active in that period, for example `2026-12-24 16:00`. Counts, and lists without times, still cover the whole log. For a full recount, run Axtopsy again with `--from` and `--to`.

"May have worked" marks findings to check first: an odd answer during a login attack, a web shell or sensitive file that answered 2xx, a refused page opened another way, a path traversal that failed and then answered 2xx, or a scanner returning to what it found. It is a hint, not proof.

**CSV** is a timeline of every request from each address with a finding of medium severity or higher, ordinary requests included, so you can follow what an attacker did afterwards. It has the columns that Timesketch expects, and also opens in Timeline Explorer or a spreadsheet. Values that a spreadsheet would run as a formula start with an apostrophe.

A `.sha256` file lists the hashes of all report files. Check them with `sha256sum -c`.

**JSON and XML** hold the same data in full, apart from attack requests beyond `--max-events` and sample lists that are capped. The main sections are:

| Key | Content |
|---|---|
| `report` | Tool version, command line, settings and warnings |
| `evidence_files` | Path, SHA-256, size, line counts, time range and unparsed samples |
| `summary` | Totals, statuses, methods and findings by severity |
| `attackers` | One entry per suspicious address, with its actions in order, what it opened after the first sign of success, and addresses it may be connected to |
| `mitre_attack` | ATT&CK version, and findings for each technique |
| `owasp_top_10` | Findings, highest severity and blind spots for each category |
| `findings` | All findings, most serious first, with ATT&CK techniques, OWASP codes, CWE, CVE, guidance and evidence |
| `fuzzing_sessions` | One entry per session |
| `brute_force`, `distributed_logins` | Login attacks from one address and from many |
| `attack_groups`, `attack_events` | Signature hits grouped by rule and address, and one by one |
| `ip_addresses`, `user_agents` | Client profiles, mapped in both directions |
| `sites` | Requests per site, if the log names it |
| `timeline`, `log_gaps` | Requests over time, and periods with no entries |

For example, to list the start and end of every fuzzing session with [jq](https://jqlang.org/):

```bash
jq -r '.fuzzing_sessions[] | [.ip, .type, .start, .end, .requests] | @tsv' axtopsy_report/report_*.json
```

## What it detects

### OWASP Top 10:2025 coverage

| Category | Log coverage | Not visible in access logs |
|---|---|---|
| A01 Broken Access Control | Good | Whether a user was entitled to what they opened; CSRF |
| A02 Security Misconfiguration | Good | Missing headers, cloud and server settings |
| A03 Software Supply Chain Failures | Partial | Compromised packages, installed versions |
| A04 Cryptographic Failures | Limited | Weak ciphers, hashes, keys and certificates |
| A05 Injection | Good | Payloads in bodies, cookies and other headers that are not logged |
| A06 Insecure Design | Partial | Most business-logic abuse |
| A07 Authentication Failures | Good | User names tried, stolen sessions, missing MFA |
| A08 Software or Data Integrity Failures | Partial | Payloads in bodies and cookies, unsigned updates |
| A09 Security Logging & Alerting Failures | Limited | Whether alerts fired and anyone acted |
| A10 Mishandling of Exceptional Conditions | Partial | Error text, and errors returned with a 200 status |

### MITRE ATT&CK mapping

IDs, names and tactics follow ATT&CK Enterprise v20.2. They were taken from [MITRE's official data](https://github.com/mitre-attack/attack-stix-data).

| Tactic | Technique | Findings |
|---|---|---|
| Reconnaissance | [T1592.002](https://attack.mitre.org/techniques/T1592/002/) Gather Victim Host Information: Software | Dependency or build file request; Debug or API documentation endpoint |
| Reconnaissance | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) Active Scanning: Vulnerability Scanning | Fuzzing: parameter name fuzzing; Fuzzing: parameter value fuzzing; Security scanner User-Agent |
| Reconnaissance | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) Active Scanning: Wordlist Scanning | Admin interface probe; Fuzzing: content discovery; Fuzzing: slow enumeration; Fuzzing: high-rate enumeration, few errors |
| Initial Access | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts | One account used from several networks; Login attacks with an answer that may be a success |
| Initial Access | [T1189](https://attack.mitre.org/techniques/T1189/) Drive-by Compromise | Cross-site scripting |
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application | Java / OGNL / Spring4Shell code execution; Log4Shell / JNDI injection; Shellshock; Code or server-side include injection; Command in a request header; Command injection; Known product exploit path; LDAP / XPath injection; NoSQL injection; Path traversal / local file inclusion; Remote file inclusion; SQL injection; Unsafe deserialization payload; XML external entity; Cloud metadata access (SSRF); Header injection (CRLF); Mass assignment / prototype pollution; Server-side request forgery; Template injection; Refused path opened through another spelling; Padding-oracle pattern; Request smuggling residue; Attack input caused server errors |
| Initial Access | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) Phishing: Spearphishing Link | Redirect parameter pointing to another site |
| Execution | [T1059](https://attack.mitre.org/techniques/T1059/) Command and Scripting Interpreter | Java / OGNL / Spring4Shell code execution; Log4Shell / JNDI injection; Code or server-side include injection; Command in a request header; Command injection; Template injection |
| Execution | [T1059.004](https://attack.mitre.org/techniques/T1059/004/) Command and Scripting Interpreter: Unix Shell | Shellshock |
| Execution | [T1059.007](https://attack.mitre.org/techniques/T1059/007/) Command and Scripting Interpreter: JavaScript | Cross-site scripting |
| Persistence | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) Server Software Component: Web Shell | Web shell name or script run from an upload folder |
| Stealth | [T1027](https://attack.mitre.org/techniques/T1027/) Obfuscated Files or Information | Double-encoded or null-byte evasion |
| Stealth | [T1070](https://attack.mitre.org/techniques/T1070/) Indicator Removal | Log injection; Period with no log entries; Clock steps back in the log |
| Credential Access | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Brute Force: Password Guessing | Login brute force |
| Credential Access | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Brute Force: Password Spraying | Password spraying or credential stuffing |
| Credential Access | [T1110.004](https://attack.mitre.org/techniques/T1110/004/) Brute Force: Credential Stuffing | Password spraying or credential stuffing |
| Credential Access | [T1552.001](https://attack.mitre.org/techniques/T1552/001/) Unsecured Credentials: Credentials In Files | Sensitive file request |
| Credential Access | [T1552.004](https://attack.mitre.org/techniques/T1552/004/) Unsecured Credentials: Private Keys | Private key or keystore request |
| Credential Access | [T1552.005](https://attack.mitre.org/techniques/T1552/005/) Unsecured Credentials: Cloud Instance Metadata API | Cloud metadata access (SSRF) |
| Discovery | [T1083](https://attack.mitre.org/techniques/T1083/) File and Directory Discovery | Path traversal / local file inclusion |
| Discovery | [T1654](https://attack.mitre.org/techniques/T1654/) Log Enumeration | Log file request |
| Collection | [T1119](https://attack.mitre.org/techniques/T1119/) Automated Collection | Object IDs read in sequence |
| Command and Control | [T1090.002](https://attack.mitre.org/techniques/T1090/002/) Proxy: External Proxy | Open proxy probe |
| Impact | [T1499.002](https://attack.mitre.org/techniques/T1499/002/) Endpoint Denial of Service: Service Exhaustion Flood | High request rate |

Some findings have no technique, because ATT&CK describes what attackers do and not weaknesses in an application. Examples are secrets in URLs, logins over plain HTTP and pages that fail often. A mapping shows what the request looks like, not that the technique succeeded.

### Signatures

Each signature is a file in [`rules/`](rules/README.md). This is a complete one:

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

Use your own rules next to the built-in ones, without changing the tool:

```bash
python3 axtopsy.py access.log --rules my_rules/
```

The report records how many rules were used, a SHA-256 of their detection logic, and any custom or disabled rules, so that a run can be repeated.

Another 38 rules look for known CVEs in Apache, IIS, nginx and PHP. They are listed in [`rules/cve/`](rules/cve/README.md). These are the general rules:

| Rule | Severity | ATT&CK | OWASP | CWE |
|---|---|---|---|---|
| [Java / OGNL / Spring4Shell code execution](rules/A05-injection/java_rce.yml) | Critical | T1190, T1059 | A05, A03 | 94 |
| [Log4Shell / JNDI injection](rules/A05-injection/log4shell.yml) | Critical | T1190, T1059 | A05, A03 | 917 |
| [Shellshock](rules/A05-injection/shellshock.yml) | Critical | T1190, T1059.004 | A05, A03 | 78 |
| [Code or server-side include injection](rules/A05-injection/code_injection.yml) | High | T1190, T1059 | A05 | 94 |
| [Command in a request header](rules/A05-injection/header_command.yml) | High | T1190, T1059 | A05 | 78 |
| [Command injection](rules/A05-injection/command_injection.yml) | High | T1190, T1059 | A05 | 78 |
| [Known product exploit path](rules/A03-supply-chain/known_exploit.yml) | High | T1190 | A03 | 1395 |
| [LDAP / XPath injection](rules/A05-injection/ldap_xpath.yml) | High | T1190 | A05 | 90 |
| [NoSQL injection](rules/A05-injection/nosqli.yml) | High | T1190 | A05 | 943 |
| [Path traversal / local file inclusion](rules/A01-access-control/traversal.yml) | High | T1190, T1083 | A01 | 22 |
| [Path characters hidden in invalid encoding](rules/A01-access-control/overlong_encoding.yml) | High | T1190, T1027 | A01 | 22 |
| [Private key or keystore request](rules/A04-cryptography/private_key.yml) | High | T1552.004 | A04 | 321 |
| [Remote file inclusion](rules/A05-injection/rfi.yml) | High | T1190 | A05 | 98 |
| [SQL injection](rules/A05-injection/sqli.yml) | High | T1190 | A05 | 89 |
| [Unsafe deserialization payload](rules/A08-integrity/deserialization.yml) | High | T1190 | A08 | 502 |
| [Web shell name or script run from an upload folder](rules/A06-insecure-design/webshell.yml) | High | T1505.003 | A06 | 434 |
| [XML external entity](rules/A02-misconfiguration/xxe.yml) | High | T1190 | A02 | 611 |
| [Cloud metadata access (SSRF)](rules/A01-access-control/cloud_metadata.yml) | Medium | T1190, T1552.005 | A01 | 918 |
| [Cross-site scripting](rules/A05-injection/xss.yml) | Medium | T1189, T1059.007 | A05 | 79 |
| [Dependency or build file request](rules/A03-supply-chain/supply_chain.yml) | Medium | T1592.002 | A03, A01 | 538 |
| [Double-encoded or null-byte evasion](rules/A05-injection/encoded_evasion.yml) | Medium | T1027 | A05 | 116 |
| [Header injection (CRLF)](rules/A05-injection/crlf.yml) | Medium | T1190 | A05 | 113 |
| [Log file request](rules/A09-logging/log_file.yml) | Medium | T1654 | A09 | 532 |
| [Log injection](rules/A09-logging/log_injection.yml) | Medium | T1070 | A09 | 117 |
| [Mass assignment / prototype pollution](rules/A08-integrity/mass_assignment.yml) | Medium | T1190 | A08 | 915 |
| [Negative price or quantity](rules/A06-insecure-design/logic_tampering.yml) | Medium | None | A06 | 841 |
| [Sensitive file request](rules/A01-access-control/sensitive_file.yml) | Medium | T1552.001 | A01 | 552 |
| [Server-side request forgery](rules/A01-access-control/ssrf.yml) | Medium | T1190 | A01 | 918 |
| [Template injection](rules/A05-injection/ssti.yml) | Medium | T1190, T1059 | A05 | 94 |
| [Admin interface probe](rules/A02-misconfiguration/admin_panel.yml) | Low | T1595.003 | A02 | 16 |
| [Debug or API documentation endpoint](rules/A02-misconfiguration/debug_endpoint.yml) | Low | T1592.002 | A02 | 489 |
| [Open proxy probe](rules/A01-access-control/open_proxy.yml) | Low | T1090.002 | A01 | 441 |

Severity drops one level when no matching request got a 2xx answer. Low-severity rules, and hits in the Referer or User-Agent, keep theirs.

### Behaviour

| Finding | OWASP | How it is recognised |
|---|---|---|
| Content discovery | A01 | A burst of errors on many different paths |
| Scan spread over many addresses | A01 | One User-Agent asking for 100 or more missing paths from many addresses, a few each |
| Large amount of data sent to one address | A01 | 1 GB or more and far above the usual, or 50 MB to an address that also attacked |
| Slow enumeration | A01 | Many missing paths, too spread out to form a burst |
| High-rate enumeration, few errors | A01 | 100 or more paths at 5 requests per second or faster, for servers that answer 200 to everything |
| Parameter name or value fuzzing | A05 | Many different query strings on one page, fast or with attack payloads |
| Object IDs read in sequence | A01 | Neighbouring numeric IDs that all answer 2xx (possible IDOR) |
| Refused path opened through another spelling | A01 | A 401 or 403, then a 2xx for a variant such as `/admin/..;/admin` |
| Redirect parameter pointing to another site | A01 | An external address in a parameter such as `next=` or `url=` |
| Risky method accepted | A02 | A 2xx answer to `PUT`, `DELETE`, `TRACE`, `CONNECT` and similar |
| Padding-oracle pattern | A04 | 100 or more near-identical encrypted values for one parameter |
| Login page served over plain HTTP | A04 | Logins whose Referer starts with `http://` |
| Secret in the URL | A06 | Passwords, API keys, session IDs or JWTs in query strings |
| Request smuggling residue | A06 | Methods with stray characters in front, such as `GPOST` |
| Script used by only one or two addresses | A06 | A script that nobody else opens, called by POST without a Referer. Finds web shells whatever their name |
| Traffic flood from many addresses | A06 | A minute with 20 times the usual traffic that no single address explains |
| High request rate | A06 | More requests per minute than `--rate` |
| Login brute force | A07 | Repeated failures from one address, also very slow ones, including one-time codes. Critical if a different answer follows many failures |
| Password spraying or credential stuffing | A07 | Failed logins from many addresses with few tries each |
| One account used from several networks | A07 | Three or more networks within an hour |
| Attack input caused server errors | A10 | Suspicious requests answered with 5xx |
| Client causing many server errors | A10 | A burst of 5xx answers to one address |
| Page fails often | A10 | One page answering 5xx to many clients |
| Sudden silence in a busy log | A09 | 20 minutes or more without entries, between hours that were busy every minute |
| Period with no entries, clock steps back | A09 | Long gaps, or entries out of time order by more than 5 minutes |
| Scanner User-Agent, many User-Agents | Recon | Names such as sqlmap, ffuf or Nuclei, or 10 or more User-Agents from one address |

## How to read the findings

Findings are leads, not verdicts. Check them against the original log before you rely on them.

- **A 2xx status does not prove that an attack worked,** and an error does not prove that it failed. Compare response sizes, then check application, database and host logs.
- **User-Agents and Referers are set by the client** and can be forged. So can `X-Forwarded-For`, apart from what your own proxies add.
- **An empty report does not mean a clean server.** It means that this log shows nothing that Axtopsy recognises.
- **A session ends at the last matching request before the quiet period,** so a late probe from the same address can extend it.
- **Common false alarms:** crawlers and exports that read IDs in sequence, single sign-on redirects, and offices or mobile networks where many people share one address.

### Handling reports

- Reports can contain personal data, and any passwords or tokens found in URLs. They also record the host name, file paths and command line of the machine that made them. Review them before sharing.
- Log content is controlled by attackers. The tool escapes it in every format and makes control characters visible. If you process the JSON or XML yourself, treat every value as untrusted.
- Work on a copy of the evidence. The tool only reads its input, but reading can still update access times on some file systems.

## Limitations

- Access logs do not normally contain POST bodies, cookies or most headers, so attacks sent there are invisible.
- A scan or login attack spread over many addresses is found only if the requests share a User-Agent or fail in the same way.
- IDs that are random or read slowly (IDOR) are not recognised. Neither is a web shell that several addresses use or that is called with GET and an unknown parameter.
- Payloads written to avoid detection can pass the signatures. Expect them to miss some.
- Do not use this report as the only basis for a conclusion. Compare it with application, error and host logs.
- There is no geolocation or reverse DNS, and crawler names are not verified. Reputation is looked up only if you ask for it.
- IIS writes spaces in User-Agents as `+`, so the two cannot be told apart afterwards.
- The older comma-separated IIS log format is not supported directly.
- Testing so far used synthetic logs with planted attacks and harmless lookalikes, public payload lists and one public log. Expect to tune the thresholds for your own site.

## Performance

One million simple lines (103 MB) from 5,000 addresses took about 30 seconds and 470 MB of memory in a small cloud environment. Logs with longer lines, many attacks or hundreds of thousands of addresses need several times as much, and their JSON and XML files get very large. All entries are held in memory. For very large logs, analyse a few files at a time or limit the scope with `--from`, `--to` and `--ip`, which keep other entries out of memory.

## Repository layout

```
axtopsy.py                    the tool
rules/                        attack signatures, one file each
  README.md                   how to write a rule
  cve/                        rules for known CVEs, by product, and catalog.csv
  _template.yml               starting point for a new rule
  ordinary_requests.txt       requests that no rule may match
  mitre_attack.json           ATT&CK names, for checking IDs offline
  mitre_attack_license.txt    license of that data
tests/test_axtopsy.py         automated tests
docs/logo.svg                 logo
docs/screenshot.png           image used in this README
examples/sample_report.html   report made from synthetic logs
CONTRIBUTING.md               how to help
LICENSE                       MIT license
pyproject.toml                package details for pip
```

## Contributing

Issues and pull requests are welcome, and a new rule needs no Python. Start with [CONTRIBUTING.md](CONTRIBUTING.md), or go straight to the [rule guide](rules/README.md).

## License

Axtopsy is released under the [MIT License](LICENSE). Copyright (c) 2026 sensei0x01.

The license does not cover the MITRE ATT&CK data in `rules/mitre_attack.json`, which comes with [its own license](rules/mitre_attack_license.txt). © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

## Responsible use

This tool is for defenders: incident response, forensics and research on logs you are allowed to analyse.
