# CVE rules

**[catalog.csv](catalog.csv) lists 496 publicly known CVEs** in Apache HTTP Server, Microsoft IIS and HTTP.sys, ASP.NET and nginx from 2011 to 26 December 2026, including three PHP flaws that are attacked through these servers. 50 of them have a rule. For each of the others, the list gives the reason why an access log cannot show it.

| Product | Known CVEs | With a rule | Without |
|---|---|---|---|
| Apache HTTP Server | 216 | 32 | 184 |
| IIS and HTTP.sys | 88 | 5 | 83 |
| ASP.NET and ASP.NET Core | 105 | 5 | 100 |
| nginx | 84 | 5 | 79 |
| PHP, through these servers | 3 | 3 | 0 |
| **Total** | **496** | **50** | **446** |

HTTP/2 Rapid Reset (CVE-2023-44487) is counted under nginx, but affects all three servers.

The list was made from the [official CVE database](https://github.com/CVEProject/cvelistV5) and compared with the [Apache](https://httpd.apache.org/security/vulnerabilities_24.html) and [nginx](https://nginx.org/en/security_advisories.html) advisories. Microsoft has no such list for IIS, so entries that name neither IIS, HTTP.sys nor ASP.NET can be missing. Separate products such as Exchange, SharePoint, NGINX Ingress and NGINX Unit are not included. The reasons were assigned from the CVE descriptions; corrections are welcome.

**A match means that a request looks like the attack.** It does not show that the server was vulnerable or that the attack worked. Check the version and setup that were running at the time.

## Covered

| Product | CVE | Rule | Severity |
|---|---|---|---|
| Apache | CVE-2011-0419 | [Apache directory listing wildcard overload](apache/cve_2011_0419.yml) | Medium |
| Apache | CVE-2011-3368, CVE-2011-3639, CVE-2011-4317 | [Apache mod_proxy reverse proxy bypass](apache/cve_2011_3368.yml) | High |
| Apache | CVE-2012-3499, CVE-2012-4558 | [Script injection in Apache status pages](apache/cve_2012_3499.yml) | Medium |
| Apache | CVE-2013-1862 | [Terminal commands hidden in the address](apache/cve_2013_1862.yml) | Medium |
| Apache | CVE-2016-4975 | [Apache mod_userdir header injection](apache/cve_2016_4975.yml) | Medium |
| Apache | CVE-2017-15715 | [Apache upload filter bypass with a trailing line break](apache/cve_2017_15715.yml) | High |
| Apache | CVE-2019-0220, CVE-2021-30641 | [Repeated slashes to pass a path rule](apache/cve_2019_0220.yml) | Low |
| Apache | CVE-2019-10092 | [Apache error page link injection](apache/cve_2019_10092.yml) | Medium |
| Apache | CVE-2019-10098, CVE-2020-1927 | [Apache mod_rewrite open redirect](apache/cve_2019_10098.yml) | Low |
| Apache | CVE-2021-40438, CVE-2021-20325, CVE-2024-39573 | [Apache mod_proxy request forgery through unix:](apache/cve_2021_40438.yml) | High |
| Apache | CVE-2021-41773 | [Apache 2.4.49 path traversal](apache/cve_2021_41773.yml) | Critical |
| Apache | CVE-2021-42013 | [Apache 2.4.50 double-encoded path traversal](apache/cve_2021_42013.yml) | Critical |
| Apache | CVE-2023-25690 | [Apache mod_proxy request splitting](apache/cve_2023_25690.yml) | High |
| Apache | CVE-2024-38472, CVE-2024-40898, CVE-2024-43394, CVE-2025-59775 | [Apache on Windows network path request](apache/cve_2024_38472.yml) | High |
| Apache | CVE-2024-38473 | [Apache access rule bypass with an encoded question mark](apache/cve_2024_38473.yml) | High |
| Apache | CVE-2024-38474 | [Apache mod_rewrite encoded question mark](apache/cve_2024_38474.yml) | Medium |
| Apache | CVE-2024-38475 | [Apache mod_rewrite access to system paths](apache/cve_2024_38475.yml) | High |
| Apache | CVE-2025-58098 | [Apache server-side include command injection](apache/cve_2025_58098.yml) | Medium |
| Apache | CVE-2026-58415, CVE-2026-42535 | [Apache WebDAV property database request](apache/cve_2026_58415.yml) | Medium |
| Apache | CVE-2026-59685 | [Windows short file name request](apache/cve_2026_59685.yml) | Low |
| Apache | CVE-2026-79768 | [Apache mod_userdir folder disclosure](apache/cve_2026_79768.yml) | Medium |
| IIS / ASP.NET | CVE-2011-1977 | [ASP.NET chart file disclosure](iis/cve_2011_1977.yml) | High |
| IIS / ASP.NET | CVE-2011-3415 | [ASP.NET login redirect to another site](iis/cve_2011_3415.yml) | Low |
| IIS / ASP.NET | CVE-2015-1635 | [Refused byte range (possible MS15-034 probe)](iis/cve_2015_1635.yml) | Low |
| IIS / ASP.NET | CVE-2017-0055 | [IIS /uncpath/ script injection](iis/cve_2017_0055.yml) | Medium |
| IIS / ASP.NET | CVE-2017-7269 | [WebDAV PROPFIND request (IIS 6)](iis/cve_2017_7269.yml) | Low |
| IIS / ASP.NET | CVE-2023-36899, CVE-2023-36560 | [ASP.NET cookieless path bypass](iis/cve_2023_36899.yml) | High |
| IIS / ASP.NET | CVE-2026-105519 | [IIS access bypass with a session token and traversal](iis/cve_2026_105519.yml) | High |
| IIS / ASP.NET | CVE-2026-142748 | [NemesIIS (ASP.NET code execution)](iis/cve_2026_142748.yml) | Critical |
| IIS / ASP.NET | CVE-2026-145705 | [IIS2Bleed preparation (web.config short name)](iis/cve_2026_145705.yml) | Critical |
| nginx | CVE-2011-4963 | [Windows folder name bypass](nginx/cve_2011_4963.yml) | Medium |
| nginx | CVE-2013-4547 | [nginx space and null byte bypass](nginx/cve_2013_4547.yml) | High |
| nginx | CVE-2026-27654 | [nginx WebDAV copy or move](nginx/cve_2026_27654.yml) | Medium |
| nginx | CVE-2026-42945 | [NGINX Rift (rewrite module overflow)](nginx/cve_2026_42945.yml) | Critical |
| nginx | CVE-2026-141133 | [nginx memory leak through a null byte](nginx/cve_2026_141133.yml) | Medium |
| PHP | CVE-2012-1823 | [PHP-CGI option injection](php/cve_2012_1823.yml) | Critical |
| PHP | CVE-2019-11043 | [PHP-FPM code execution behind nginx](php/cve_2019_11043.yml) | Critical |
| PHP | CVE-2024-4577 | [PHP-CGI option injection on Windows](php/cve_2024_4577.yml) | Critical |

Notes:

- **CVE-2026-145705 (IIS2Bleed):** the leak itself is not visible, because IIS does not log byte ranges or the HTTP version. The rule finds the preparation step: a request for the short name of `web.config`, normally answered with 404.
- **CVE-2026-42945 (NGINX Rift):** the rule finds long runs of characters that nginx has to expand, as in public exploits. An attack with a different layout can be missed.
- **CVE-2026-59685:** the rule finds any request with an 8.3 short name. Most hits will be scanning for hidden files.
- **CVE-2026-141133:** the rule finds any null byte in the path that got a 2xx answer.
- **Low rules** (CVE-2015-1635, CVE-2017-7269, CVE-2019-0220) find a sign that ordinary traffic also leaves. Treat them as a hint to look closer, not as an attack.
- **CVE-2015-1635 and CVE-2017-7269:** the attack itself is in a header that is not logged. The rules use the refused range (416) and the PROPFIND method instead.
- **CVE-2026-79768:** Apache describes the flaw but not the exact request. The rule is based on that description.

## Not covered, and why

These 446 CVEs have no rule, because a rule would either never match or flag normal visitors. No finding from Axtopsy says anything about them.

| `reason` | CVEs | Meaning | Examples |
|---|---|---|---|
| `undisclosed` | 134 | The vendor published no details of the request | CVE-2024-38477, CVE-2026-128142 |
| `connection` | 83 | The attack is in the TLS, HTTP/2, HTTP/3 or network connection, below the logged request | CVE-2023-44487, CVE-2026-119618, CVE-2026-42530 |
| `local` | 52 | It needs an account, a local program or configuration access on the server | CVE-2019-0211, CVE-2026-24072 |
| `header` | 45 | The attack is in a request header or cookie that access logs do not record | CVE-2011-3192, CVE-2021-31166, CVE-2022-21907 |
| `upstream` | 41 | It comes from the other side: a backend, DNS, LDAP or certificate server | CVE-2024-38476, CVE-2021-23017 |
| `body` | 32 | The attack is in the request body or its framing | CVE-2021-44790, CVE-2013-2028, CVE-2025-55315 |
| `file` | 16 | It needs a crafted or special file that is already on the server | CVE-2022-41741, CVE-2024-7347 |
| `setup` | 16 | The request depends on the rules in the server's own configuration, so there is no common pattern | CVE-2026-9256, CVE-2026-42533 |
| `ordinary` | 14 | The request looks like a normal one, so a rule would flag normal visitors | CVE-2017-9798, CVE-2024-39884 |
| `not_http` | 13 | It is not in the web part: mail, stream, FTP or a separate service | CVE-2026-28753, CVE-2024-39792 |

To look for these, use error logs, crash records, process logs and network captures, and check the installed version. If details of an `undisclosed` flaw are published later, a rule may become possible.

## Add a CVE

Follow the [rule guide](../README.md), and also:

- Name the file after the first CVE, such as `cve_2021_41773.yml`, and list all matching CVEs in `cve`.
- Link the vendor advisory and the page that describes the request in `references`.
- Match the part of the request that triggers the flaw, not one public exploit's file names or host names.
- Add or change its line in `catalog.csv`. If an access log cannot show the flaw, give a `reason` there instead of writing a weak rule.
