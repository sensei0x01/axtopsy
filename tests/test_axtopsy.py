"""Run with: python3 -m unittest discover -s tests"""
import csv
import gzip
import json
import subprocess
import sys
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import axtopsy  # noqa: E402

CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/143.0"


def clf(ip, sec, request, status=200, size=500, ua=CHROME):
    clock = f"{sec // 3600:02}:{sec // 60 % 60:02}:{sec % 60:02}"
    return f'{ip} - - [24/Dec/2026:{clock} +0000] "{request} HTTP/1.1" {status} {size} "-" "{ua}"'


class ReportCase(unittest.TestCase):
    def run_tool(self, lines, *options):
        """Run the tool on some lines and return the JSON report."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        source = self.folder / "access.log"
        source.write_text("\n".join(lines) + "\n", encoding="utf-8")
        done = subprocess.run(
            [sys.executable, str(ROOT / "axtopsy.py"), str(source), "-o", str(self.folder / "out"), *options],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(done.returncode, 0, done.stderr.decode(errors="replace"))
        return json.loads(self.output("json").read_text(encoding="utf-8"))

    def output(self, kind):
        found = list((self.folder / "out").glob("*." + kind))
        self.assertEqual(len(found), 1, found)
        return found[0]

    def titles(self, report):
        return {f["title"] for f in report["findings"]}


class Parsing(ReportCase):
    def test_time_zone_is_converted_to_utc(self):
        line = clf("203.0.113.1", 7200, "GET /").replace("+0000", "+0200")
        self.assertEqual(self.run_tool([line])["summary"]["first_request"], "2026-12-24T00:00:00Z")

    def test_iis(self):
        report = self.run_tool([
            "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status cs(User-Agent)",
            "2026-12-24 08:30:00 2001:db8::1 GET /a.aspx id=1 200 Mozilla/5.0+(Windows)"])
        self.assertEqual(report["ip_addresses"][0]["ip"], "2001:db8::1")
        self.assertEqual(report["user_agents"][0]["user_agent"], "Mozilla/5.0 (Windows)")

    def test_json_lines(self):
        line = json.dumps({"remote_addr": "203.0.113.2", "time_iso8601": "2026-12-24T10:00:00+02:00",
                           "request": "GET /a HTTP/1.1", "status": 200})
        self.assertEqual(self.run_tool([line])["summary"]["first_request"], "2026-12-24T08:00:00Z")

    def test_node_style_line(self):
        line = f'2025-03-01T03:43:36.169Z ::ffff:172.18.10.1 302 "GET /a?b=1" - "{CHROME}"'
        report = self.run_tool([line])
        event = axtopsy.Parser(0, False, None).parse(line, 0, 1)[1]
        self.assertEqual((event.ip, event.status, event.method, event.uri, event.ua),
                         ("172.18.10.1", 302, "GET", "/a?b=1", CHROME))
        self.assertEqual(report["summary"]["first_request"], "2025-03-01T03:43:36Z")

    def test_other_orders(self):
        for line in ('203.0.113.9 2026-12-24 10:00:01,250 GET /x 200 512',
                     '2026-12-24T12:00:01+0200 "GET /x HTTP/1.1" 200 512 "https://a.example/" "UA" 203.0.113.9',
                     '"GET /x HTTP/1.1" 200 512 203.0.113.9 [24/Dec/2026:10:00:01 +0000]'):
            with self.subTest(line=line):
                event = axtopsy.Parser(0, False, None).parse(line, 0, 1)[1]
                self.assertEqual((int(event.ts), event.ip, event.status, event.size, event.uri),
                                 (1798106401, "203.0.113.9", 200, 512, "/x"))

    def test_error_log_lines_are_not_requests(self):
        line = ('2026/12/24 10:00:00 [error] 12#12: *1 open() failed, client: 203.0.113.9, '
                'request: "GET /x HTTP/1.1", host: "a.example"')
        self.assertIsNone(axtopsy.Parser(0, False, None).parse(line, 0, 1))

    def test_iis_line_with_unicode_separator(self):
        report = self.run_tool([
            "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status",
            "2026-12-10 10:00:00 203.0.113.1 GET /:\u201d,1)\u2028Shared+Sub+New\u2028/.../.../a x 200"])
        self.assertEqual(report["evidence_files"][0]["unparsed"], 0)
        found = [f for f in report["findings"] if "CVE-2026-142748" in f["cve"]]
        self.assertEqual(found[0]["severity"], "critical")

    def test_bad_lines_are_counted(self):
        report = self.run_tool([clf("203.0.113.1", 0, "GET /"), "not a log line"])
        self.assertEqual(report["evidence_files"][0]["unparsed"], 1)


class Detection(ReportCase):
    def test_fuzzing_start_and_end(self):
        report = self.run_tool([clf("203.0.113.5", 3600 + k, f"GET /word{k}", 404, ua="ffuf/2.1") for k in range(50)])
        session = report["fuzzing_sessions"][0]
        self.assertEqual((session["start"], session["end"], session["requests"]),
                         ("2026-12-24T01:00:00Z", "2026-12-24T01:00:49Z", 50))

    def test_brute_force_with_possible_success(self):
        lines = [clf("203.0.113.6", k, "POST /login", 302 if k == 29 else 200) for k in range(30)]
        found = [f for f in self.run_tool(lines)["findings"] if f["title"] == "Login brute force"]
        self.assertEqual(found[0]["severity"], "critical")
        self.assertTrue(found[0]["sign_of_success"])
        self.assertEqual([m["id"] for m in found[0]["mitre"]], ["T1110.001", "T1078"])

    def test_traversal_that_fails_then_works(self):
        lines = [clf("203.0.113.8", k, "GET /bill?t=" + "../" * (4 + k) + "etc/passwd", s)
                 for k, s in enumerate((500, 500, 200))]
        found = [f for f in self.run_tool(lines)["findings"] if f["title"].startswith("Path traversal")]
        self.assertTrue(found[0]["sign_of_success"])

    def test_signatures(self):
        cases = {
            "/i?id=1%27%20UNION%20SELECT%20NULL--": "sqli", "/d?f=../../../etc/passwd": "traversal",
            "/q?s=%3Cscript%3Ealert(1)%3C/script%3E": "xss", "/p?h=1;whoami": "command_injection",
            "/.env": "sensitive_file", "/uploads/a.php?cmd=id": "webshell", "/l?u[$ne]=x": "nosqli",
            "/?x=$%7Bjndi:ldap://evil.example/a%7D": "log4shell", "/o?d=rO0ABXNyABFq": "deserialization",
            "/f?u=http://169.254.169.254/latest": "cloud_metadata", "/f?u=http://127.0.0.1/": "ssrf", "/%252e%252e%252fetc": "encoded_evasion"}
        scanner = axtopsy.Scanner(axtopsy.RuleSet().rules.values())
        for uri, rule in cases.items():
            with self.subTest(uri=uri):
                self.assertIn(rule, scanner.url(uri))

    def test_ordinary_requests_are_not_flagged(self):
        scanner = axtopsy.Scanner(axtopsy.RuleSet().rules.values())
        for uri in ("/", "/search?q=how+to+system+design", "/search?q=select+shoes+from+italy", "/a?name=O%27Brien",
                    "/login?next=/account", "/api/items?filter[price]=10", "/wiki/Foo_(bar)", "/list?page=2",
                    "/blog/access-logs", "/roles?role=editor", "/search?q=cats+%26+dogs%3B+birds"):
            with self.subTest(uri=uri):
                self.assertEqual(scanner.url(uri), ())


class Evidence(ReportCase):
    """Who sent a request, and whether it is counted once."""
    LINE = '198.51.100.7 - - [24/Dec/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 5 "-" "curl/8"'

    def ips(self, lines, *args):
        return {x["ip"]: x["requests"] for x in self.run_tool(lines, *args)["ip_addresses"]}

    def test_prefixes_do_not_change_the_client(self):
        for prefix in ("Dec 24 10:00:00 web1 nginx: ", "<134>Dec  4 10:00:00 10.0.0.9 nginx[12]: ", "2026-12-24T10:00:00.123456789Z stdout F ",
                       "2026-12-24T10:00:00Z ", "<134>1 2026-12-24T10:00:00Z web1 nginx 12 - - ", "web-1  | ", "10.0.0.9 nginx ", "shop.example:443 "):
            with self.subTest(prefix):
                self.assertEqual(self.ips([prefix + self.LINE]), {"198.51.100.7": 1})

    def test_login_name_cannot_replace_the_client(self):
        for user in ("8.8.8.8", "8.8.8.8 -", "- 8.8.8.8 - -"):
            with self.subTest(user):
                self.assertEqual(self.ips([self.LINE.replace("- - [", f"- {user} [")]), {"198.51.100.7": 1})

    def test_docker_json(self):
        self.assertEqual(self.ips([json.dumps({"log": self.LINE + "\n", "stream": "stdout", "time": "2026-12-24T10:00:00Z"})]), {"198.51.100.7": 1})

    def test_compressed_copy_is_read_once(self):
        with tempfile.TemporaryDirectory() as folder:
            data = "\n".join(self.LINE.replace("/a", f"/{n}") for n in range(50)).encode() + b"\n"
            Path(folder, "access.log").write_bytes(data)
            Path(folder, "access.log.gz").write_bytes(gzip.compress(data))
            for order in (["access.log", "access.log.gz"], ["access.log.gz", "access.log"]):
                parser = axtopsy.Parser(0, False, None)
                with mock.patch.object(axtopsy, "log"):
                    events, _, _, warnings = axtopsy.read_logs([str(Path(folder, x)) for x in order], parser, lambda e: True, 1e9)
                self.assertEqual(len(events), 50)
                self.assertEqual(len(warnings), 1)

    def test_forwarded_chain_is_read_from_the_right(self):
        line = '{} - - [24/Dec/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 5 "-" "curl/8" "{}"'
        self.assertEqual(self.ips([line.format("10.0.0.1", "8.8.8.8, 198.51.100.7")], "--xff"), {"198.51.100.7": 1})
        self.assertEqual(self.ips([line.format("10.0.0.1", "8.8.8.8, 198.51.100.7, 10.0.0.2")], "--xff"), {"198.51.100.7": 1})
        self.assertEqual(self.ips([line.format("203.0.113.9", "8.8.8.8")], "--xff"), {"203.0.113.9": 1})
        self.assertEqual(self.ips([line.format("203.0.113.9", "8.8.8.8")], "--xff", "--trusted-proxy", "203.0.113.0/24"), {"8.8.8.8": 1})

    def test_forged_headers_do_not_hide_a_scan(self):
        lines = [f'203.0.113.9 - - [24/Dec/2026:10:00:{n // 20:02} +0000] "GET /x{n} HTTP/1.1" 404 5 "-" "a" "9.9.{n // 250}.{n % 250}"' for n in range(1000)]
        report = self.run_tool(lines, "--xff")
        self.assertIn("Fuzzing: content discovery", self.titles(report))
        self.assertTrue(any("--trusted-proxy" in w for w in report["report"]["warnings"]))

    def test_hidden_proxy_is_mentioned(self):
        report = self.run_tool([clf("10.0.0.1", n, "GET /") for n in range(150)])
        self.assertTrue(any("proxy or load balancer" in w for w in report["report"]["warnings"]))

    def test_cut_event_list_keeps_the_worst(self):
        lines = [clf("203.0.113.9", n, f"GET /admin-{n}/phpmyadmin/", 404) for n in range(300)] + [clf("203.0.113.9", 900, "GET /x?a=1;whoami")]
        report = self.run_tool(lines, "--max-events", "100")
        self.assertTrue(any("whoami" in x["uri"] for x in report["attack_events"]))
        self.assertTrue(any("--max-events" in w for w in report["report"]["warnings"]))

    def test_iis_fields_are_kept(self):
        lines = ["#Fields: date time cs-host cs-method cs-uri-stem cs-uri-query c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken",
                 "2026-12-24 10:00:00 shop.example GET /i.aspx id=1;WAITFOR+DELAY+'0:0:5'-- 203.0.113.9 curl 200 0 0 5012",
                 "2026-12-24 10:00:01 intra.example GET / - 203.0.113.8 curl 401 2 5 3"]
        report = self.run_tool(lines)
        found = next(f for f in report["findings"] if f["title"] == "SQL injection")
        self.assertTrue(found["sign_of_success"])
        self.assertEqual(found["samples"][0]["time_taken_ms"], 5012)
        self.assertEqual({x["site"] for x in report["sites"]}, {"shop.example", "intra.example"})
        self.assertEqual(self.run_tool(lines, "--site", "intra.example")["summary"]["requests"], 1)

    def test_cloud_formats(self):
        lines = {
            "alb": 'https 2026-12-24T10:00:00.186641Z app/lb/50dc 198.51.100.7:2817 10.0.0.1:80 0.086 0.048 0.037 200 200 34 366 '
                   '"GET https://shop.example:443/a?b=1 HTTP/1.1" "curl/8" ECDHE TLSv1.2 arn:aws:x "Root=1" "shop.example" "arn:c" 0',
            "caddy": json.dumps({"ts": 1798106400.5, "request": {"remote_ip": "198.51.100.7", "method": "GET", "host": "shop.example",
                                 "uri": "/a?b=1", "headers": {"User-Agent": ["curl/8"]}}, "status": 200, "size": 366, "duration": 0.17}),
            "cloudflare": json.dumps({"ClientIP": "198.51.100.7", "ClientRequestHost": "shop.example", "ClientRequestMethod": "GET", "ClientRequestURI": "/a?b=1",
                                      "EdgeStartTimestamp": 1798106400000000000, "EdgeResponseStatus": 200, "EdgeResponseBytes": 366, "ClientRequestUserAgent": "curl/8"}),
            "azure": json.dumps({"time": "2026-12-24T10:00:00Z", "properties": {"clientIP": "198.51.100.7", "httpMethod": "GET", "requestUri": "/a", "requestQuery": "b=1",
                                 "userAgent": "curl/8", "httpStatus": 200, "sentBytes": 366, "host": "shop.example"}}),
            "google": json.dumps({"timestamp": "2026-12-24T10:00:00Z", "httpRequest": {"requestMethod": "GET", "requestUrl": "https://shop.example/a?b=1", "status": 200,
                                  "responseSize": "366", "userAgent": "curl/8", "remoteIp": "198.51.100.7", "latency": "0.17s"}})}
        for name, line in lines.items():
            with self.subTest(name):
                got = axtopsy.Parser(0, False, None).parse(line, 0, 1)[1]
                self.assertEqual((got.ip, got.method, got.uri, got.status, got.size, got.ua), ("198.51.100.7", "GET", "/a?b=1", 200, 366, "curl/8"))
                self.assertEqual(axtopsy.iso(got.ts)[:16], "2026-12-24T10:00")

    def test_utf16_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "access.log")
            path.write_text(self.LINE + "\n" + self.LINE + "\n", encoding="utf-16")
            with mock.patch.object(axtopsy, "log"):
                self.assertEqual(len(axtopsy.read_logs([str(path)], axtopsy.Parser(0, False, None), lambda e: True, 1e9)[0]), 2)


class Behaviour(ReportCase):
    """Normal activity that must stay quiet, and attacks that must not."""
    def crowd(self, minutes=60, step=20):
        """Ordinary visitors, one request every few seconds."""
        pages = ["/", "/index.php", "/product.php?id=4", "/about", "/cart"]
        return [clf(f"198.51.100.{n % 40 + 1}", n * step, "GET " + pages[n % 5], 200, 4000 + n % 7) for n in range(minutes * 60 // step)]

    def found(self, lines, *args):
        lines = sorted(lines, key=lambda x: x.split("[")[1][:20])
        return {f["title"]: f for f in self.run_tool(lines, *args)["findings"]}

    def test_office_login_is_quiet(self):
        lines = []
        for n in range(25):
            lines += [clf("192.0.2.10", n * 20, "POST /login", 200, 900)] if n % 8 == 0 else []
            lines.append(clf("192.0.2.10", n * 20 + 5, "POST /login", 302, 0))
        self.assertNotIn("Login brute force", self.found(lines))

    def test_ordinary_posts_are_quiet(self):
        for path in ("/api/token", "/account/cart/update", "/session/refresh", "/blog-info"):
            with self.subTest(path):
                lines = [clf("192.0.2.10", n * 60, "POST " + path, 200, 500 if n != 40 else 700) for n in range(60)]
                self.assertNotIn("Login brute force", self.found(lines))

    def test_brute_force_with_success(self):
        lines = [clf("192.0.2.10", n, "POST /login", 200, 900) for n in range(40)] + [clf("192.0.2.10", 41, "POST /login", 302, 0)]
        f = self.found(lines)["Login brute force"]
        self.assertEqual((f["severity"], f["sign_of_success"]), ("critical", True))

    def test_slow_brute_force(self):
        lines = [clf("192.0.2.10", n * 360, "POST /login", 401 if n < 199 else 302) for n in range(200)]
        self.assertTrue(self.found(lines)["Login brute force"]["sign_of_success"])

    def test_code_and_get_password_guessing(self):
        codes = [clf("192.0.2.10", n // 5, "POST /api/verify-otp", 400) for n in range(300)]
        self.assertIn("Login brute force", self.found(codes))
        gets = [clf("192.0.2.10", n // 5, f"GET /signin?user=bob&password=p{n}", 200, 900) for n in range(300)]
        self.assertIn("Login brute force", self.found(gets))

    def test_spraying_when_failures_answer_200(self):
        lines = [clf(f"192.0.2.{n % 40 + 1}", n * 10, "POST /login", 200, 900, "tool") for n in range(120)]
        self.assertIn("Password spraying or credential stuffing", self.found(lines))

    def test_web_shell_with_a_random_name(self):
        shell = [clf("203.0.113.9", 60 * n + 7, "POST /content/x7f3a.php", 200, 300) for n in range(50)]
        f = self.found(self.crowd() + shell)["Script used by only one or two addresses"]
        self.assertEqual(f["ip"], "203.0.113.9")
        self.assertNotIn("Script used by only one or two addresses", self.found(self.crowd()))

    def test_data_volume(self):
        big = [clf("203.0.113.9", 60 * n, f"GET /export/{n}.zip", 200, 500_000_000) for n in range(10)]
        self.assertIn("Large amount of data sent to one address", self.found(self.crowd() + big))
        self.assertNotIn("Large amount of data sent to one address", self.found(self.crowd()))

    def test_hole_in_a_busy_log(self):
        busy = self.crowd(360)
        hole = [x for n, x in enumerate(busy) if not 120 * 60 <= n * 20 < 240 * 60]
        self.assertIn("Sudden silence in a busy log", self.found(hole))
        self.assertNotIn("Sudden silence in a busy log", self.found(busy))

    def test_scan_over_many_addresses(self):
        scan = [clf(f"203.0.113.{n % 100 + 1}", n, f"GET /dir{n}/", 404, 200, "scan") for n in range(1000)]
        self.assertIn("Scan spread over many addresses", self.found(self.crowd() + scan))

    def test_flood(self):
        flood = [clf(f"203.0.{n % 5}.{n % 100 + 1}", 1800 + n // 100, "GET /", 200) for n in range(6000)]
        self.assertIn("Traffic flood from many addresses", self.found(self.crowd() + flood))

    def test_numeric_parameter_name_fuzzing(self):
        self.assertIn("Fuzzing: parameter name fuzzing", self.found([clf("203.0.113.9", n // 20, f"GET /a.php?w{n}=1", 200) for n in range(300)]))

    def test_story_after_success_and_linked_address(self):
        lines = self.crowd() + [clf("203.0.113.9", 100, "POST /uploads/a.php", 200, 10), clf("203.0.113.9", 200, "GET /admin/users", 200, 5000),
                                clf("203.0.113.9", 300, "GET /admin/export", 200, 90 << 20), clf("203.0.113.77", 400, "POST /uploads/a.php", 200, 10, "other")]
        report = self.run_tool(sorted(lines, key=lambda x: x.split("[")[1][:20]))
        who = next(a for a in report["attackers"] if a["ip"] == "203.0.113.9")
        self.assertIn("/admin/export", [p["path"] for p in who["after_success"]["pages"]])
        self.assertIn("203.0.113.77", [x["ip"] for x in who["related"]])
        self.assertIn("Large amount of data sent to one address", self.titles(report))
        with open(self.output("csv"), encoding="utf-8-sig", newline="") as f:
            self.assertIn("/admin/users", [x["uri"] for x in csv.DictReader(f)])

    def test_public_file_is_one_finding(self):
        report = self.run_tool([clf(f"198.51.100.{n}", n, "GET /misc/sample.log") for n in range(1, 20)])
        self.assertEqual([(f["title"], f["severity"], f["ip"]) for f in report["findings"]], [("Log file request", "low", "")])

    def test_old_log_is_not_a_new_cve(self):
        line = clf("203.0.113.9", 1, "GET /" + "+" * 80 + "x").replace("/2026:", "/2015:")
        self.assertEqual([f["severity"] for f in self.run_tool([line])["findings"] if f["cve"]], ["low"])

    def test_report_hashes(self):
        self.run_tool([clf("203.0.113.9", 1, "GET /")])
        for row in self.output("sha256").read_text().splitlines():
            digest, name = row.split("  ")
            self.assertEqual(axtopsy.sha256(str(self.folder / "out" / name)), digest)


class Reputation(ReportCase):
    LINES = [clf(ip, n, "GET /") for n, ip in enumerate(["8.8.8.8", "1.1.1.1", "9.9.9.9", "10.0.0.5"])]

    def verdicts(self, report):
        return {x["ip"]: x["reputation"]["verdict"] for x in report["ip_addresses"]}

    def test_without_a_source(self):
        self.assertEqual(self.verdicts(self.run_tool(self.LINES)),
                         {"8.8.8.8": "Not checked", "1.1.1.1": "Not checked", "9.9.9.9": "Not checked", "10.0.0.5": "Internal"})

    def test_block_list(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "bad.txt")
            path.write_text("# comment\n8.8.8.8 ; note\n1.1.1.0/24\n10.0.0.0/8\n2001:db8::/32\n", encoding="utf-8")
            report = self.run_tool(self.LINES, "--bad-ips", str(path))
        self.assertEqual(self.verdicts(report),
                         {"8.8.8.8": "Listed", "1.1.1.1": "Listed", "9.9.9.9": "No reports", "10.0.0.5": "Internal"})
        self.assertEqual(report["report"]["reputation"]["lists"][0]["entries"], 4)

    def lookup(self, status=200, limit=100):
        asked = []

        class Server(BaseHTTPRequestHandler):
            def do_GET(self):
                ip = parse_qs(urlsplit(self.path).query)["ipAddress"][0]
                asked.append((ip, self.headers["Key"]))
                score = {"8.8.8.8": 100, "1.1.1.1": 40}.get(ip, 0)
                self.send_response(status)
                self.end_headers()
                self.wfile.write(json.dumps({"data": {"abuseConfidenceScore": score, "totalReports": score, "isp": "<b>x"}}).encode())

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Server)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        rep = {"report": {"warnings": []}, "ip_addresses": [
            {"ip": ip, "network": axtopsy.network(ip), "highest_severity": sev, "requests": 1}
            for ip, sev in [("9.9.9.9", ""), ("1.1.1.1", "high"), ("8.8.8.8", "critical"), ("10.0.0.5", "critical"), ("proxy", "")]]}
        try:
            with mock.patch.object(axtopsy, "ABUSEIPDB", f"http://127.0.0.1:{server.server_port}/check"), \
                    mock.patch.object(axtopsy, "log"), mock.patch.dict("os.environ", {"no_proxy": "*"}):
                axtopsy.add_reputation(rep, [], "secret", limit)
        finally:
            server.shutdown()
            server.server_close()
        return rep, asked

    def test_abuseipdb(self):
        rep, asked = self.lookup()
        self.assertEqual(asked, [("8.8.8.8", "secret"), ("1.1.1.1", "secret"), ("9.9.9.9", "secret")])
        self.assertEqual(self.verdicts(rep), {"8.8.8.8": "Malicious", "1.1.1.1": "Suspicious", "9.9.9.9": "No reports",
                                              "10.0.0.5": "Internal", "proxy": "Not checked"})
        self.assertNotIn("secret", json.dumps(rep))

    def test_abuseipdb_limits_and_errors(self):
        rep, asked = self.lookup(limit=1)
        self.assertEqual(len(asked), 1)
        self.assertIn("--max-lookups", rep["report"]["warnings"][0])
        rep, asked = self.lookup(status=429)
        self.assertEqual(len(asked), 1)
        self.assertIn("daily limit", rep["report"]["warnings"][0])
        self.assertEqual(self.verdicts(rep)["8.8.8.8"], "Not checked")


class Output(ReportCase):
    def test_log_content_is_escaped(self):
        report = self.run_tool([clf("203.0.113.7", 0, "GET /<script>alert(1)</script>\u202e\x07")])
        page = self.output("html").read_text(encoding="utf-8")
        self.assertRegex(page, r'<input id="from" value="\d{4}-\d\d-\d\d \d\d:\d\d:\d\d"')
        self.assertNotIn("<script>alert(1)", page)
        self.assertNotIn("\u202e", page)
        root = ET.parse(self.output("xml")).getroot()
        self.assertEqual(len(root.find("findings")), len(report["findings"]))

    def test_pdf_document(self):
        lines = [clf("203.0.113.7", n, "GET /view?f=../../../../etc/passwd", status) for n, status in enumerate((404, 404, 200))]
        self.run_tool(lines, "--case", "Shop <b>")
        page = self.output("html").read_text(encoding="utf-8")
        paper = page[page.index('<div class="paper">'):page.index('<div class="app">')]
        for text in ("An attack may have succeeded", "Recommended actions", "may have been read", "SHA-256", "Shop &lt;b&gt;"):
            self.assertIn(text, paper)
        self.assertNotIn("<button", paper)
        self.assertNotIn("<details", paper)
        self.run_tool([clf("203.0.113.7", 0, "GET /")])
        self.assertIn("Nothing suspicious was found", self.output("html").read_text(encoding="utf-8"))

    def test_report_names(self):
        line = [clf("203.0.113.7", 0, "GET /")]
        self.run_tool(line)
        self.assertRegex(self.output("html").name, r"^report_\d{8}T\d{6}Z\.html$")
        self.run_tool(line, "--case", 'Case 42: "shop/web"')
        self.assertRegex(self.output("html").name, r"^Case_42_shop_web_\d{8}T\d{6}Z\.html$")
        self.assertEqual(self.output("html").stem, self.output("json").stem)
        with tempfile.TemporaryDirectory() as folder:
            name = lambda case: Path(axtopsy.report_paths(folder, case, "2026-12-26T18:12:19Z", ["html"])["html"]).name
            self.assertEqual(name("\u0642\u0636\u064a\u0629"), "\u0642\u0636\u064a\u0629_20261226T181219Z.html")
            Path(folder, "access_review_20261226T181219Z.json").touch()
            Path(folder, "access.json").touch()
            self.assertEqual([Path(f).name for f in axtopsy.collect_inputs([folder])[0]], ["access.json"])
            self.assertEqual(name("../.."), "report_20261226T181219Z.html")
            Path(folder, "report_20261226T181219Z.json").touch()
            self.assertEqual(name(""), "report_20261226T181219Z_2.html")

    def test_guidance_uses_known_techniques(self):
        known = axtopsy.RuleSet().attack["techniques"]
        for ids, _, _ in axtopsy.GUIDE.values():
            for technique in ids.split():
                self.assertIn(technique, known)


RULE = """id: my_rule
name: My rule
author: tester
severity: high
where: [url]
meaning: Someone did it.   # a comment
next_step: 'Check: the ''server'' log.'
patterns:
  - '/secret-door\\b'
tests:
  match:
    - '/secret-door'
    - '/a/secret-door?x=1'
  ignore:
    - '/secret'
    - '/secret-doors'
"""


class Rules(ReportCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.rules = Path(folder.name)

    def write(self, text, name="my_rule.yml"):
        path = self.rules / name
        path.write_text(text, encoding="utf-8")
        return str(path)

    def check(self, *options):
        done = subprocess.run([sys.executable, str(ROOT / "axtopsy.py"), "--test-rules", *options],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return done.returncode, done.stdout.decode(errors="replace")

    def test_built_in_rules_pass(self):
        code, text = self.check()
        self.assertEqual(code, 0, text)

    def test_custom_rule_is_used_and_recorded(self):
        path = self.write(RULE)
        self.assertEqual(self.check("--rules", path)[0], 0)
        report = self.run_tool([clf("203.0.113.1", 0, "GET /secret-door")], "--rules", path)
        self.assertIn("My rule", self.titles(report))
        self.assertEqual(report["findings"][0]["next_step"], "Check: the 'server' log.")
        self.assertEqual(report["report"]["rules"]["custom"], ["my_rule"])

    def test_same_id_replaces_built_in_rule(self):
        path = self.write(RULE.replace("id: my_rule", "id: xss"), "xss.yml")
        rules = axtopsy.RuleSet([path])
        self.assertEqual(rules.rules["xss"].name, "My rule")
        self.assertNotEqual(rules.fingerprint(), axtopsy.RuleSet().fingerprint())

    def test_disabled_rule(self):
        self.assertNotIn("xss", axtopsy.RuleSet(disabled=["xss"]).rules)
        with self.assertRaises(axtopsy.RuleError):
            axtopsy.RuleSet(disabled=["no_such_rule"])

    def test_mistakes_are_explained(self):
        cases = [
            ("severity: high", "severity: urgent", "'severity' must be one of"),
            ("severity: high\n", "", "the field 'severity' is missing"),
            ("author: tester", "autor: tester", "unknown field 'autor'"),
            ("where: [url]", "where: [body]", "'where' takes"),
            ("where: [url]", "where: url", "'where' must be a list"),
            ("severity: high", "severity: high\nmitre: [T1562]", "'T1562' is not in MITRE ATT&CK"),
            ("severity: high", "severity: high\ncve: [2021-41773]", "is not a CVE number"),
            ("severity: high", "severity: high\nmethod: [get]", "is not an HTTP method"),
            ("severity: high", "severity: high\nstatus: [999]", "is not an HTTP status"),
            ("severity: high", "severity: high\nowasp: [A11]", "'A11' is not an OWASP"),
            ("'/secret-door\\b'", "'/secret(door'", "not a valid regular expression"),
            ("'/secret-door\\b'", "'(?:secret)?'", "matches empty text"),
            ("'/secret-door\\b'", "'(a)\\1'", "back-reference"),
            ("'/secret-door\\b'", "'/it's'", "my_rule.yml:9: the quotes do not match"),
            ("'/secret-door\\b'", '"/secret"', "put this value in 'single quotes'"),
            ("  - '/secret-door\\b'", "\t- '/x'", "indent with spaces"),
            ("name: My rule", "name: Mine: all mine", "my_rule.yml:2: put this value"),
            ("name: My rule", "name: My rule\nname: Again", "appears twice")]
        for old, new, message in cases:
            with self.subTest(new=new):
                self.assertIn(old, RULE)
                with self.assertRaises(axtopsy.RuleError) as caught:
                    axtopsy.RuleSet([self.write(RULE.replace(old, new, 1))])
                self.assertIn(message, str(caught.exception))

    def test_check_finds_bad_examples(self):
        for old, new, message in [
                ("    - '/secret'\n", "    - '/x/secret-door'\n", "should be ignored, but matches"),
                ("    - '/secret-door'\n", "    - '/nothing'\n", "should match, but does not"),
                ("'/secret-door\\b'", "'/s'", "false alarm on an ordinary request"),
                ("'/secret-door\\b'", "'/secret-door\\b'\n  - '/never'", "pattern 2 is not covered"),
                ("'/secret-door\\b'", "'/secret-door\\b'\n  - '(?:a+)+!'", "too slow")]:
            with self.subTest(new=new):
                code, text = self.check("--rules", self.write(RULE.replace(old, new, 1)))
                self.assertEqual(code, 1)
                self.assertIn(message, text)

    def test_cve_rules_are_documented(self):
        guide = (ROOT / "rules" / "cve" / "README.md").read_text(encoding="utf-8")
        for rule in axtopsy.RuleSet().rules.values():
            for number in rule.cve:
                self.assertIn(number, guide)

    def test_cve_catalogue_matches_the_rules(self):
        with open(ROOT / "rules" / "cve" / "catalog.csv", encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        numbers = [r["cve"] for r in rows]
        self.assertEqual(len(numbers), len(set(numbers)))
        listed = {(r["cve"], i) for r in rows for i in r["rule"].split()}
        self.assertEqual(listed, {(n, r.id) for r in axtopsy.RuleSet().rules.values() for n in r.cve})
        for r in rows:
            self.assertEqual(r["status"], "rule" if r["rule"] else "no rule", r["cve"])
            self.assertNotEqual(bool(r["rule"]), bool(r["reason"]), r["cve"])

    def test_rule_limited_to_a_method_or_status(self):
        scan = axtopsy.Scanner(axtopsy.RuleSet().rules.values())
        self.assertIn("cve_2017_7269", scan.request("/", "PROPFIND", 207))
        self.assertNotIn("cve_2017_7269", scan.request("/", "GET", 200))
        self.assertIn("cve_2015_1635", scan.request("/", "GET", 416))
        self.assertNotIn("cve_2015_1635", scan.request("/", "GET", 200))

    def test_template_is_a_valid_rule(self):
        text = (ROOT / "rules" / "_template.yml").read_text(encoding="utf-8")
        code, out = self.check("--rules", self.write(text))
        self.assertEqual(code, 0, out)

    def test_every_rules_folder_is_packaged(self):
        project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        for path in (ROOT / "rules").rglob("*.yml"):
            self.assertIn(f'"{path.parent.relative_to(ROOT).as_posix()}/*.yml"', project)


if __name__ == "__main__":
    unittest.main()
