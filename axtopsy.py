#!/usr/bin/env python3
"""
Axtopsy - an autopsy for your web access logs.

Reads Apache, Nginx, IIS (W3C), Node.js and JSON-lines access logs, plain or compressed
(.gz .bz2 .xz), and writes HTML, JSON and/or XML reports. Standard library only,
works offline (only --abuseipdb uses the network), never writes to the evidence files.

Examples
  python3 axtopsy.py access.log
  python3 axtopsy.py /evidence/nginx/ -o case42 -f html,json
  python3 axtopsy.py u_ex*.log --from 2026-12-01 --to 2026-12-03T12:00
  python3 axtopsy.py access.log --ip 203.0.113.0/24
  python3 axtopsy.py access.log --exclude-ip 10.0.0.5 --xff

Findings are tagged with OWASP Top 10:2025 categories, CWE numbers and MITRE ATT&CK
techniques.

Attack signatures are read from the rules folder, one file each. See rules/README.md
to write your own, then use --test-rules to check it and --rules to load it.

Detections are leads, not verdicts: a signature match shows that something was
requested, and an HTTP 200 does not prove that an attack worked. Every hit
carries file:line so it can be checked against the original log.
"""
from __future__ import annotations

import argparse
import base64
import bisect
import codecs
import csv
import bz2
import glob
import gzip
import hashlib
import html
import ipaddress
import json
import lzma
import os
import platform
import re
import site
import sys
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import NamedTuple
from urllib.parse import unquote, urlencode
from xml.sax.saxutils import escape as xml_escape

VERSION = "1.0"
COPYRIGHT = "Copyright (c) 2026 sensei0x01"
AUTHOR_URL = "https://github.com/sensei0x01"
SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
MAX_LINE = 65536      # longer lines are cut before parsing
MAX_SCAN = 16384      # characters of one field given to the signatures


def log(msg):
    print(msg, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------
class Event(NamedTuple):
    ts: float      # epoch seconds, UTC
    ip: str
    user: str
    method: str    # "" when the request line is malformed
    uri: str       # path + query, exactly as logged
    proto: str
    status: int
    size: int
    ref: str
    ua: str
    src: int       # index into the evidence file list
    line: int
    peer: str = ""       # address of the connection when ip came from X-Forwarded-For
    chain: str = ""      # the X-Forwarded-For value as logged
    host: str = ""       # site or server the request was for, if logged
    ms: int = -1         # time taken in milliseconds, -1 if not logged
    sub: str = ""        # IIS substatus and Windows status, if not 0


MONTHS = {m: i + 1 for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}
Q = r'"([^"\\]*(?:\\.[^"\\]*)*)"'
CLF_RE = re.compile(
    r'^([^\[]*)\[([^\]]+)\]\s+' + Q + r'\s+(\d{3}|-)\s+(\d+|-)'
    r'(?:\s+' + Q + r'\s+' + Q + r')?(.*)$', re.S)
# For servers that logged unescaped quotes inside the request.
CLF_LOOSE_RE = re.compile(
    r'^([^\[]*)\[([^\]]+)\]\s+"(.*)"\s+(\d{3}|-)\s+(\d+|-)'
    r'(?:\s+"([^"]*)"\s+"([^"]*)")?(.*)$', re.S)
W3C_DATE_RE = re.compile(r'^\d{4}-\d\d-\d\d[ \t]')
# Pieces used when a line follows none of the known layouts (Node.js and others).
# Text that log shippers put in front of a line. Only a known prefix is removed: taking just any later address as
# the client would let a visitor choose it, because the login name in the line is theirs to pick.
PREFIX_RE = re.compile(
    r"^(?:(?:<\d{1,3}>(?:\d )?)?(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT[\d:.,]+(?:Z|[+-]\d\d:?\d\d)?) "
    r"(?:(?:stdout|stderr) [FP] |[^\s\[\]]+ [^\s:\[\]]+(?:\[\d+\])?: |[^\s\[\]]+ \S+ (?:\d+|-) \S+ (?:-|\[[^\]]*\]) )?"
    r"|[\w.-]+ +\| )")
# AWS load balancers: type (newer ones), time, balancer, client, target, three durations, statuses, sizes, request, agent
ALB_RE = re.compile(
    r'^(?:(?:https?|h2|grpcs?|wss?) )?(\d{4}-\d\d-\d\dT[\d:.]+Z) \S+ (\S+:\d+) \S+ (-?[\d.]+) (-?[\d.]+) (-?[\d.]+) '
    r'(\d{3}|-) (?:\d{3}|-) \d+ (\d+) "([^"]*)" "([^"]*)"(?: \S+ \S+ \S+ "[^"]*" "([^"]*)")?')
ANY_TIME_RE = re.compile(
    r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?|"
    r"\d\d/[A-Z][a-z]{2}/\d{4}:\d\d:\d\d:\d\d(?: [+-]\d{4})?")
_VERB = r"(?:GET|POST|HEAD|PUT|DELETE|PATCH|OPTIONS|TRACE|CONNECT|PROPFIND|MOVE|COPY)"
ANY_REQUEST_RE = re.compile(r'"(' + _VERB + r' [^"]*)"|(?<!\S)(' + _VERB + r" \S+(?: HTTP/[\d.]+)?)")
METHOD_RE = re.compile(r'^[A-Za-z][A-Za-z_-]{1,30}$')
IIS_DEFAULT_FIELDS = (
    "date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip "
    "cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status "
    "time-taken").split()
JSON_KEYS = {
    "ip": ("remote_addr", "client_ip", "clientip", "remote_ip", "remoteip",
           "c-ip", "clienthost", "ip", "true-client-ip"),
    "ts": ("time_iso8601", "time_local", "@timestamp", "timestamp", "time",
           "msec", "ts", "starttimeutc", "edgestarttimestamp"),
    "request": ("request", "request_line"),
    "method": ("request_method", "requestmethod", "clientrequestmethod", "httpmethod", "method", "verb"),
    "uri": ("request_uri", "requesturi", "requestpath", "clientrequesturi", "requesturl", "url", "uri", "path"),
    "query": ("requestquery",),
    "status": ("status", "status_code", "response_status", "httpstatus", "edgeresponsestatus", "response",
               "downstreamstatus"),
    "size": ("body_bytes_sent", "edgeresponsebytes", "sentbytes", "responsesize", "bytes_sent", "bytes", "size",
             "downstreamcontentsize"),
    "ref": ("http_referer", "clientrequestreferer", "http_referrer", "referer", "referrer"),
    "ua": ("http_user_agent", "user-agent", "clientrequestuseragent", "user_agent", "useragent", "agent"),
    "user": ("remote_user", "user", "username"),
    "xff": ("http_x_forwarded_for", "x_forwarded_for", "x-forwarded-for", "xff"),
    "host": ("clientrequesthost", "http_host", "requesthost", "vhost", "host", "server_name"),
    "seconds": ("request_time", "duration", "latency", "timetaken"),
}


def as_ip(token):
    """Return a normalised IP from '1.2.3.4', '1.2.3.4:80' or '[::1]:80'."""
    t = token.strip().strip('"')
    if t.startswith("["):
        t = t[1:].split("]")[0]
    elif t.count(":") == 1:
        t = t.split(":")[0]
    try:
        ip = ipaddress.ip_address(t)
    except ValueError:
        return None
    mapped = getattr(ip, "ipv4_mapped", None)
    return str(mapped or ip)


class Parser:
    def __init__(self, assume_offset, use_xff, custom_regex, trusted=()):
        self.assume = assume_offset          # seconds east of UTC
        self.use_xff = use_xff
        self.custom = re.compile(custom_regex) if custom_regex else None
        self.pool = {}
        self.minutes = {}
        self.ips = {}
        self.trusted = list(trusted)
        self.trust = {}
        self.xff_used = 0
        self.xff_refused = Counter()
        self.naive_times = 0
        self.reset()

    def reset(self):
        self.fields = None
        self.w3c_date = None

    def keep(self, s):
        return self.pool.setdefault(s, s)

    def ip(self, token):
        got = self.ips.get(token)
        if got is None:
            got = self.ips[token] = as_ip(token) or ""
        return got

    def is_proxy(self, ip):
        """Internal addresses and those named with --trusted-proxy may report who they forward for."""
        got = self.trust.get(ip)
        if got is None:
            a = ipaddress.ip_address(ip)
            got = self.trust[ip] = (network(ip) in ("internal", "loopback") or any(a in n for n in self.trusted))
        return got

    def client(self, addr, xff):
        """Return (client, connection address, forwarded chain).

        Each proxy adds the address it saw at the end of X-Forwarded-For, and everything further left can be
        invented by the sender. So the chain is read from the right, past the proxies that are trusted."""
        ip = self.ip(addr) or addr
        if not self.use_xff or not xff or xff == "-":
            return ip, "", ""
        chain = xff.replace("+", " ")
        if not self.ip(addr) or not self.is_proxy(ip):
            self.xff_refused[ip] += 1
            return ip, "", chain
        found = ip
        for part in reversed(chain.split(",")):
            hop = self.ip(part.strip())
            if not hop:
                break
            found = hop
            if not self.is_proxy(hop):
                break
        self.xff_used += found != ip
        return found, ip, chain

    # -- time ------------------------------------------------------------
    def clf_time(self, s):
        # 24/Dec/2026:16:07:33 +0200  -> the minute part is cached
        key = s[:17] + s[20:]
        base = self.minutes.get(key)
        if base is None:
            d, mon, y = s[:11].split("/")
            tz = s[20:].strip()
            if re.match(r"^[+-]\d{4}$", tz):
                off = (int(tz[1:3]) * 3600 + int(tz[3:5]) * 60) * (-1 if tz[0] == "-" else 1)
            else:
                off = self.assume
                self.naive_times += 1
            dt = datetime(int(y), MONTHS[mon.title()], int(d), int(s[12:14]),
                          int(s[15:17]), tzinfo=timezone.utc)
            base = self.minutes[key] = dt.timestamp() - off
        return base + int(s[18:20])

    def any_time(self, v):
        if isinstance(v, (int, float)) or re.match(r"^\d{9,19}(\.\d+)?$", str(v)):
            f = float(v)
            for limit, unit in ((1e17, 1e9), (1e14, 1e6), (1e11, 1e3)):    # nano-, micro- and milliseconds
                if f > limit:
                    return f / unit
            return f
        s = str(v).strip().strip("[]")
        if len(s) > 11 and s[2:3] == "/":
            return self.clf_time(s)
        s = re.sub(r"(\.\d{6})\d+", r"\1", s.replace("Z", "+00:00"))
        s = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", s)
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            self.naive_times += 1
            return dt.replace(tzinfo=timezone.utc).timestamp() - self.assume
        return dt.timestamp()

    # -- helpers -----------------------------------------------------------
    @staticmethod
    def split_request(req):
        parts = req.split(" ")
        if len(parts) >= 2 and METHOD_RE.match(parts[0]):
            if len(parts) > 2 and parts[-1].startswith("HTTP/"):
                return parts[0], " ".join(parts[1:-1]), parts[-1]
            if parts[1][:1] in "/*" or "://" in parts[1]:
                return parts[0], " ".join(parts[1:]), ""
        return "", req, ""

    def make(self, ts, client, user, method, uri, proto, status, size, ref, ua, src, n, host="", ms=-1, sub=""):
        k = self.keep
        ip, peer, chain = client
        dash = lambda v: "" if v in ("-", None) else str(v)
        num = lambda v: int(v) if str(v).isdigit() else 0
        return Event(ts, k(ip), k(dash(user)), k(method.upper()), k(uri), k(proto),
                     num(status), num(size), k(dash(ref)), k(dash(ua)), src, n,
                     k(peer), k(chain), k(dash(host).lower()), ms, k(sub))

    # -- formats -----------------------------------------------------------
    def parse(self, line, src, n):
        """Return (format, Event), (format, None) for headers, or None."""
        if self.custom:
            m = self.custom.search(line)
            return ("custom", self.from_mapping(m.groupdict(), src, n)) if m else None
        c = line[:1]
        if c == "#":
            low = line.lower()
            if low.startswith("#fields:"):
                self.fields = line[8:].split()
            elif low.startswith("#date:"):
                self.w3c_date = (line[6:].split() or [None])[0]
            return ("w3c", None)
        if c == "{":
            obj = json.loads(line)
            inner = obj.get("log") if isinstance(obj.get("log"), str) else None
            if inner and "stream" in obj:                         # written by Docker around the server's own line
                got = self.parse(inner.rstrip("\r\n"), src, n)
                return ("docker " + got[0], got[1]) if got else None
            return "json", self.from_json(obj, src, n)
        m = ALB_RE.match(line)
        if m:
            when_, client, a, b, c, status, size, req, ua, host = m.groups()
            method, uri, proto = self.split_request(req)
            url = re.match(r"^[a-z]+://([^/?#]+)(.*)$", uri, re.I)
            if url:
                host, uri = host if host not in (None, "-", "") else re.sub(r":\d+$", "", url[1]), url[2] or "/"
            ms = sum(max(0.0, float(x)) for x in (a, b, c)) * 1000
            return "aws-elb", self.make(self.any_time(when_), self.client(client, None), "", method, uri, proto,
                                        status, size, "", ua, src, n, host, int(ms))
        if W3C_DATE_RE.match(line) or (self.fields and "[" not in line[:120]):
            return "iis-w3c", self.from_w3c(line, src, n)
        m = PREFIX_RE.match(line)
        got = self.from_clf(line[m.end():], src, n) if m else None
        if got:
            return "prefixed " + got[0], got[1]
        return self.from_clf(line, src, n) or self.from_any_order(line, src, n)

    def from_any_order(self, line, src, n):
        """Find the time, address, request and status wherever they are."""
        when = ANY_TIME_RE.search(line)
        req = ANY_REQUEST_RE.search(line)
        if not when or not req or when.start() > req.start() and when.start() < req.end():
            return None
        after = re.findall(r'"([^"]*)"', line[req.end():])
        ref = after[0] if len(after) > 1 else None
        rest = re.sub(r'"[^"]*"', " ", line[:when.start()] + " " + line[when.end():]
                      if when.start() > req.end() else
                      line[:when.start()] + " " + line[when.end():req.start()] + " " + line[req.end():])
        if when.start() > req.end():
            rest = rest.replace(req[0], " ")
        ip = status = None
        size = "-"
        for tok in rest.split():
            tok = tok.strip("[](),;")
            if ip is None and ("." in tok or "::" in tok) and as_ip(tok):
                ip = tok
            elif status is None and re.match(r"^[1-5]\d\d$", tok):
                status = tok
            elif status and size == "-" and tok.isdigit():
                size = tok
            elif ref is None and tok.startswith(("http://", "https://")):
                ref = tok
        if not ip or not status:
            return None
        method, uri, proto = self.split_request(req[1] or req[2])
        return "other", self.make(self.any_time(when[0].replace(",", ".")), self.client(ip, None), "", method, uri,
                                  proto, status, size, ref, after[-1] if after else "", src, n)

    def from_clf(self, line, src, n):
        m = CLF_RE.match(line) or CLF_LOOSE_RE.match(line)
        if not m:
            return None
        head, ts, req, status, size, ref, ua, rest = m.groups()
        tok = head.split()
        if not tok:
            return None
        fmt, host = "combined" if ua is not None else "common", ""
        if len(tok) > 1 and self.ip(tok[1]):      # "vhost:port client ident user"
            host, tok = tok[0], tok[1:]
            fmt = "vhost-" + fmt
        elif len(tok) > 1 and tok[1] != "-":      # other text in front: the client is the address before the first "-"
            k = next((k for k in range(1, len(tok) - 1) if tok[k + 1] == "-" and self.ip(tok[k])), 0)
            if not k and not self.ip(tok[0]):
                return None                       # do not guess who the client was
            tok = tok[k:]
        xff = None
        if self.use_xff and rest:
            for q in re.findall(r'"([^"]*)"', rest):
                if self.ip(q.split(",")[0].strip()):
                    xff = q
                    break
        user = " ".join(tok[2:]) if len(tok) > 2 else ""
        method, uri, proto = self.split_request(req)
        return fmt, self.make(self.clf_time(ts), self.client(tok[0], xff), user,
                              method, uri, proto, status, size, ref, ua, src, n, re.sub(r":\d+$", "", host))

    def from_w3c(self, line, src, n):
        # Split on plain spaces only: IIS logs decoded URLs, which can hold other separators.
        vals = line.split("\t") if "\t" in line else [v for v in line.split(" ") if v]
        fields = self.fields or IIS_DEFAULT_FIELDS
        if len(vals) != len(fields):
            return None
        d = {f.lower(): v for f, v in zip(fields, vals)}
        ts = self.any_time_w3c(d)
        stem = d.get("cs-uri-stem") or d.get("cs-uri") or "-"
        query = d.get("cs-uri-query", "-")
        uri = stem + ("?" + query if query not in ("-", "") else "")
        xff = d.get("x-forwarded-for") or d.get("cs(x-forwarded-for)")
        plus = lambda v: (v or "-").replace("+", " ")
        ip = d.get("c-ip")
        if not ip:
            return None
        known = lambda k: "" if d.get(k) in (None, "-", "") else d[k]
        host = re.sub(r":\d+$", "", known("cs-host") or known("cs(host)")) or known("s-sitename") or known("s-ip")
        sub = ".".join(filter(None, [known("sc-substatus")])) if known("sc-substatus") not in ("", "0") else ""
        if known("sc-win32-status") not in ("", "0"):
            sub = f"{sub or 0} win32 {known('sc-win32-status')}"
        took = known("time-taken")
        ms = int(float(took) * (1 if took.isdigit() else 1000)) if re.match(r"^\d+(\.\d+)?$", took) else -1
        return self.make(ts, self.client(ip, xff), d.get("cs-username"),
                         d.get("cs-method", ""), uri, d.get("cs-version", ""),
                         d.get("sc-status"), d.get("sc-bytes"),
                         plus(d.get("cs(referer)")), plus(d.get("cs(user-agent)")),
                         src, n, host, ms, sub)

    def any_time_w3c(self, d):
        # IIS writes W3C logs in UTC unless --assume-offset says otherwise.
        day = d.get("date") or self.w3c_date
        key = (day, d["time"][:5])
        base = self.minutes.get(key)
        if base is None:
            dt = datetime.fromisoformat(f"{day}T{d['time'][:5]}:00")
            base = dt.replace(tzinfo=timezone.utc).timestamp() - self.assume
            self.minutes[key] = base
        return base + float(d["time"][6:] or 0)

    def from_json(self, obj, src, n):
        low = {str(k).lower(): v for k, v in obj.items()}
        # Caddy, Azure and Google put the request one level down; Caddy lists headers as arrays.
        for part in ("properties", "httprequest", "request"):
            if isinstance(low.get(part), dict):
                inner = {str(k).lower(): v for k, v in low.pop(part).items()}
                if isinstance(inner.get("headers"), dict):
                    inner.update({str(k).lower(): ", ".join(map(str, v)) if isinstance(v, list) else v
                                  for k, v in inner["headers"].items()})
                low.update(inner)
        got = {"requesturl": low.get("requesturl")}
        for name, keys in JSON_KEYS.items():
            for key in keys:
                if low.get(key) not in (None, "") and not isinstance(low[key], (dict, list)):
                    got[name] = low[key]
                    break
        return self.from_mapping(got, src, n)

    def from_mapping(self, g, src, n):
        g = {k: v for k, v in g.items() if v is not None}
        method, uri, proto = str(g.get("method", "")), g.get("uri"), str(g.get("proto", ""))
        if uri is None or (not method and "request" in g):
            method, uri, proto = self.split_request(str(g.get("request", "")))
        uri = str(uri)
        url = re.match(r"^https?://([^/?#]+)(.*)$", uri, re.I)
        if url and g.get("requesturl"):
            uri = url[2] or "/"
        if g.get("query") and "?" not in uri:
            uri += "?" + str(g["query"])
        took = re.match(r"^\d+(?:\.\d+)?(?=s?$)", str(g.get("seconds", "")))
        return self.make(self.any_time(g["ts"]), self.client(str(g["ip"]), g.get("xff")),
                         g.get("user"), method, uri, proto, g.get("status"),
                         g.get("size"), g.get("ref"), g.get("ua"), src, n, re.sub(r":\d+$", "", str(g.get("host", ""))),
                         int(float(took[0]) * 1000) if took else -1)


def open_log(path):
    with open(path, "rb") as f:
        magic = f.read(6)
    if magic[:2] in (b"\xff\xfe", b"\xfe\xff"):                    # UTF-16, common for logs saved on Windows
        return codecs.EncodedFile(open(path, "rb"), "utf-8", "utf-16", "backslashreplace")
    if magic[:4] == b"PK\x03\x04":
        raise OSError("this is a zip archive; unpack it first")
    if magic[:2] == b"\x1f\x8b":
        return gzip.open(path, "rb")
    if magic[:3] == b"BZh":
        return bz2.open(path, "rb")
    if magic == b"\xfd7zXZ\x00":
        return lzma.open(path, "rb")
    return open(path, "rb")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def collect_inputs(items):
    """Expand files, globs and folders. Folders are filtered by file name."""
    files, skipped = [], []
    for item in items:
        paths = [item] if os.path.exists(item) else sorted(glob.glob(item))
        if not paths:
            raise SystemExit(f"error: no such file or folder: {item}")
        for p in paths:
            if not os.path.isdir(p):
                files.append(p)
                continue
            for root, dirs, names in os.walk(p):
                dirs.sort()
                for name in sorted(names):
                    full = os.path.join(root, name)
                    low = name.lower()
                    if re.search(r"_\d{8}t\d{6}z(_\d+)?\.(html|json|xml|csv|sha256)$", low):
                        continue                # an earlier report, not evidence
                    ok = re.search(r"log|access|^(u_)?(ex|nc)\d", low) and "error" not in low
                    (files if ok and os.path.isfile(full) else skipped).append(full)
    seen, out = set(), []
    for f in files:
        real = os.path.realpath(f)
        if real not in seen:
            seen.add(real)
            out.append(f)
    return out, skipped


def read_logs(files, parser, keep_event, gap_seconds):
    events, evidence, gaps, hashes, warnings = [], [], [], {}, []
    for path in files:
        info = {"path": os.path.abspath(path)}
        evidence.append(info)
        try:
            st = os.stat(path)
            digest = sha256(path)
            info.update(size_bytes=st.st_size, modified=iso(st.st_mtime), sha256=digest)
        except OSError as e:
            info["note"] = f"could not be read: {e}"
            warnings.append(f"{path}: {e}")
            continue
        if digest in hashes:
            info["note"] = f"identical to {hashes[digest]}; skipped so hits are not counted twice"
            warnings.append(f"{path}: {info['note']}")
            continue
        hashes[digest] = path
        log(f"  reading {path}")
        src = len(evidence) - 1
        parser.reset()
        formats, bad, samples = Counter(), 0, []
        lines = first = last = high = None
        lines = back = cut = kept = 0
        back_sample = None
        content, packed, before = hashlib.sha256(), False, (len(events), len(gaps))
        try:
            with open_log(path) as fh:
                packed = isinstance(fh, (gzip.GzipFile, bz2.BZ2File, lzma.LZMAFile))
                for raw in fh:
                    lines += 1
                    if packed:
                        content.update(raw)
                    if lines == 1 and raw.startswith(b"\xef\xbb\xbf"):
                        raw = raw[3:]
                    if len(raw) > MAX_LINE:
                        raw, cut = raw[:MAX_LINE], cut + 1
                    line = raw.decode("utf-8", "backslashreplace").rstrip("\r\n")
                    if not line.strip("\x00 \t"):
                        if line:
                            bad += 1
                            samples.append({"line": lines, "text": "(line of NUL bytes or blanks)"})
                        continue
                    try:
                        got = parser.parse(line, src, lines)
                    except (ValueError, KeyError, IndexError, TypeError, OverflowError,
                            RecursionError, AttributeError):
                        got = None
                    if not got:
                        bad += 1
                        if len(samples) < 20:
                            samples.append({"line": lines, "text": line[:300]})
                        continue
                    fmt, ev = got
                    if ev is None:
                        if fmt != "w3c":
                            bad += 1
                        continue
                    formats[fmt] += 1
                    ts = ev.ts
                    if high is None:
                        first = last = high = ts
                    else:
                        if ts - high > gap_seconds:
                            gaps.append({"scope": os.path.basename(path), "start": iso(high),
                                         "end": iso(ts), "hours": round((ts - high) / 3600, 1),
                                         "evidence": f"{os.path.basename(path)}:{lines}"})
                        # Entries are written when a request ends, so small steps
                        # back are normal. Minutes are not.
                        if high - ts > 300:
                            back += 1
                            back_sample = back_sample or f"{os.path.basename(path)}:{lines}"
                        high, first, last = max(high, ts), min(first, ts), max(last, ts)
                    if keep_event(ev):
                        events.append(ev)
                        kept += 1
        except (OSError, EOFError, lzma.LZMAError) as e:
            info["note"] = f"reading stopped after line {lines}: {e}"
            warnings.append(f"{path}: {info['note']}")
        # The same log, once as it is and once compressed.
        if packed and content.hexdigest() in hashes:
            del events[before[0]:], gaps[before[1]:]
            info["note"] = f"same content as {hashes[content.hexdigest()]}; skipped so hits are not counted twice"
            warnings.append(f"{path}: {info['note']}")
            continue
        if packed:
            hashes[content.hexdigest()] = path
            info["content_sha256"] = content.hexdigest()
        parsed = sum(formats.values())
        info.update(format=", ".join(f for f, _ in formats.most_common()) or "not recognised",
                    lines=lines, parsed=parsed, in_scope=kept, unparsed=bad,
                    truncated_lines=cut, first_entry=iso(first), last_entry=iso(last),
                    time_steps_back=back, time_step_back_first=back_sample or "",
                    unparsed_samples=samples[:20])
        if bad:
            warnings.append(f"{os.path.basename(path)}: {bad:,} of {lines:,} lines could not be parsed")
    return events, evidence, gaps, warnings


# --------------------------------------------------------------------------
# OWASP Top 10:2025. Category membership follows the CWE lists on owasp.org.
# --------------------------------------------------------------------------
# code, name, coverage, what is looked for, what an access log cannot show
OWASP = [
    ("A01", "Broken Access Control", "Good",
     "Path traversal, SSRF, forced browsing, ID enumeration, 401/403 bypass, open redirects, exposed files",
     "Whether a user was entitled to what they opened. CSRF."),
    ("A02", "Security Misconfiguration", "Good",
     "XXE, admin panels, debug and API documentation endpoints, risky HTTP methods accepted",
     "Missing security headers, cloud and server settings, XXE sent in a request body."),
    ("A03", "Software Supply Chain Failures", "Partial",
     "Exploit paths of known vulnerable products, requests for dependency and build files",
     "Compromised packages or build systems, installed versions."),
    ("A04", "Cryptographic Failures", "Limited",
     "Private key requests, padding-oracle patterns, login pages served over plain HTTP",
     "Weak ciphers, hashes, keys and certificates. These need a configuration or code review."),
    ("A05", "Injection", "Good",
     "SQL, NoSQL, LDAP, XPath, command, code, template, JNDI, header injection, XSS, file inclusion",
     "Payloads in POST bodies, cookies and other headers that are not logged."),
    ("A06", "Insecure Design", "Partial",
     "Web shells and scripts in upload folders, secrets in URLs, missing rate limits, negative prices, request smuggling",
     "Most business-logic abuse, which looks like normal use."),
    ("A07", "Authentication Failures", "Good",
     "Brute force, password spraying and credential stuffing, one account used from many addresses",
     "Which user names were tried, stolen sessions, weak passwords, missing MFA."),
    ("A08", "Software or Data Integrity Failures", "Partial",
     "Serialized objects for PHP, Java, .NET, Python and Node.js, mass assignment, prototype pollution",
     "Payloads in bodies and cookies, unsigned updates, CI/CD tampering."),
    ("A09", "Security Logging & Alerting Failures", "Limited",
     "Log injection, exposed log files, periods with no entries, clock steps back, damaged lines",
     "Whether alerts fired and whether anyone acted on them."),
    ("A10", "Mishandling of Exceptional Conditions", "Partial",
     "Attack input that caused server errors, clients causing many errors, pages that fail often",
     "The error text itself, failing open, and errors returned with a 200 status."),
]
TITLE_TAGS = {
    "Fuzzing: content discovery": ("A01", 425), "Fuzzing: slow enumeration": ("A01", 425),
    "Fuzzing: high-rate enumeration, few errors": ("A01", 425),
    "Fuzzing: parameter name fuzzing": ("A05", 20), "Fuzzing: parameter value fuzzing": ("A05", 20),
    "Login brute force": ("A07", 307), "High request rate": ("A06", 799)}

# Techniques that belong to several tactics: the one that fits a web server.
MAIN_TACTIC = {"T1078": "Initial Access"}
# Guidance for behaviour findings: (ATT&CK ids, what it means, what to check next).
# Attack signatures carry their own guidance in their rule file.
# No ids means that no technique fits, e.g. for a weakness instead of an action.
GUIDE = {
    "Fuzzing: content discovery": ("T1595.003", "A tool tried a long list of file and folder names to see what exists.",
                                   "Review the answers that differed from the rest, and what the client did afterwards."),
    "Fuzzing: slow enumeration": ("T1595.003", "A client tried many names slowly, possibly to avoid being noticed.",
                                  "Check whether the names come from a word list or from old, broken links."),
    "Fuzzing: high-rate enumeration, few errors": ("T1595.003", "A client opened many pages very quickly.",
                                                   "Could be a scanner or a crawler. Check the User-Agent and the paths."),
    "Fuzzing: parameter name fuzzing": ("T1595.002", "A tool tried many parameter names to find hidden ones.",
                                        "Look at the answers whose size differed."),
    "Fuzzing: parameter value fuzzing": ("T1595.002", "A tool sent many different values to one page to find a flaw.",
                                         "Look at the answers whose status or size differed."),
    "Login brute force": ("T1110.001", "One address tried to log in many times.",
                          "Check the application log for the account names, and for a login at the time of the odd answer."),
    "Scan spread over many addresses": ("T1595.003", "Many addresses each tried a few names, which looks like one scan sent through different addresses.",
                                        "Look at the requests that did find something, and block by User-Agent or network rather than by address."),
    "Script used by only one or two addresses": (
        "T1505.003", "A script was used only by one or two clients that knew its address. A hidden web shell is used this way.",
        "Find the file on disk, check when it appeared and what it does. If it is unknown, keep a copy and treat the server as compromised."),
    "Large amount of data sent to one address": ("", "One address received far more data than others. This can be a data theft, or a normal download or backup.",
                                                 "Check what the largest files hold, and whether this client should have them."),
    "Traffic flood from many addresses": ("T1499.002", "Many addresses together sent far more requests than usual.",
                                          "Compare with server load and with planned campaigns. Look for a shared User-Agent or page."),
    "Sudden silence in a busy log": ("T1070", "Entries are missing from a time when the site was busy. An attacker may have removed them.",
                                     "Compare with proxy, firewall and system logs for the same time, and check for restarts."),
    "High request rate": ("T1499.002", "One address sent an unusually high number of requests.",
                          "Compare with server load. Could also be a crawler, a monitor or a shared address."),
    "Refused path opened through another spelling": (
        "T1190", "A page was refused, then opened with a slightly different address. The access rule may be bypassable.",
        "Repeat both requests in a test. Review everything this client opened that way."),
    "Object IDs read in sequence": ("T1119", "A client read records one after another by counting up the ID.",
                                    "Find out who the records belong to, and whether this client was allowed to see them."),
    "Redirect parameter pointing to another site": (
        "T1566.002", "A link on your site was made to send visitors to another site, a common phishing trick.",
        "Check whether the target is a known partner, and limit redirects to a list of allowed sites."),
    "Padding-oracle pattern": ("T1190", "A client changed an encrypted value byte by byte, which can reveal its content.",
                               "Find out what the value protects, and use authenticated encryption."),
    "Password spraying or credential stuffing": (
        "T1110.003 T1110.004", "Many addresses each tried a few logins, which avoids per-address limits.",
        "Check the application log for the account names. Reset accounts that logged in from these addresses."),
    "Secret in the URL": ("", "The site puts a password, key or session ID in its addresses, where logs and browsers keep it.",
                          "Replace the exposed secrets, and send them in the request body or a header instead."),
    "Login page served over plain HTTP": ("", "The login form was opened without encryption, so passwords could be read in transit.",
                                          "Redirect all pages to HTTPS and enable HSTS."),
    "Request smuggling residue": ("T1190", "A broken request method suggests that a proxy and the server read requests differently.",
                                  "Compare proxy and server logs at this time, and update both."),
    "Attack input caused server errors": ("T1190", "Suspicious requests made the application fail, so the input reached deeper code.",
                                          "Read the application error log at these times for stack traces and database errors."),
    "Client causing many server errors": ("", "One client received many server errors in a short time.",
                                          "Compare with outages. If there was none, check what this client was sending."),
    "Page fails often": ("", "This page fails for many visitors.", "Fix the error, and make sure that no details are shown."),
    "One account used from several networks": ("T1078", "One account was used from different networks within an hour.",
                                               "Ask the user. Mobile networks and VPNs can look the same."),
    "Security scanner User-Agent": ("T1595.002", "The client named itself as a security testing tool.",
                                    "Check whether an authorised test was running."),
    "Many User-Agents from one address": ("", "One address used many different browser names.",
                                          "Usually a shared office or mobile address. Suspicious if the requests look automated."),
    "Period with no log entries": ("T1070", "The log has a hole. Entries may be missing, or nobody visited.",
                                   "Compare with system uptime, log rotation and other logs for the same time."),
    "Clock steps back in the log": ("T1070", "Entries are out of order by more than a few minutes.",
                                    "Compare with the system clock history and another log source."),
}
METHOD_GUIDE = ("", "The server accepted a method that can change or reveal data.",
                "Check what was changed, and turn the method off if nothing needs it.")

# --------------------------------------------------------------------------
# Rule files
# --------------------------------------------------------------------------
class RuleError(Exception):
    pass


def _scalar(text, where):
    """Read one YAML value: 'single quoted', plain text, or [a, list]."""
    text = text.strip()
    if text.startswith("'"):
        m = re.match(r"'((?:[^']|'')*)'\s*(?:#.*)?$", text)
        if not m:
            raise RuleError(f"{where}: the quotes do not match. Write a quote inside the text twice: ''")
        return m[1].replace("''", "'")
    if text.startswith("["):
        m = re.match(r"\[([^\[\]'\"]*)\]\s*(?:#.*)?$", text)
        if not m:
            raise RuleError(f"{where}: a list in brackets takes plain words only, such as [url, headers]")
        return [x.strip() for x in m[1].split(",") if x.strip()]
    text = re.split(r"\s#", text, maxsplit=1)[0].rstrip()
    if text[:1] and text[0] in "\"{}]&*!|>%@`,?" or ": " in text or text.endswith(":") or text.startswith("- "):
        raise RuleError(f"{where}: put this value in 'single quotes'")
    return text


def read_rule_yaml(text, name):
    """Read the small part of YAML that rule files use. Every rule file is also valid
    YAML, so editors and other tools can read it, but Axtopsy needs no YAML library."""
    lines = []
    for n, raw in enumerate(text.lstrip("\ufeff").splitlines(), 1):
        body = raw.strip()
        if body and not body.startswith("#") and body != "---":
            lead = raw[:len(raw) - len(raw.lstrip())]
            if "\t" in lead:
                raise RuleError(f"{name}:{n}: indent with spaces, not tabs")
            lines.append((n, len(lead), body))

    def block(i, indent):
        """Read lines from i at this indent. Returns (value, next line)."""
        out = [] if lines[i][2].startswith("- ") else {}
        while i < len(lines) and lines[i][1] >= indent:
            n, depth, body = lines[i]
            where = f"{name}:{n}"
            if depth != indent:
                raise RuleError(f"{where}: unexpected indentation")
            if isinstance(out, list):
                if not body.startswith("- "):
                    raise RuleError(f"{where}: expected a list item that starts with '- '")
                out.append(_scalar(body[2:], where))
                i += 1
                continue
            m = re.match(r"([A-Za-z_][\w-]*):(?:\s+(.*))?$", body)
            if not m:
                raise RuleError(f"{where}: expected 'name: value'")
            if m[1] in out:
                raise RuleError(f"{where}: '{m[1]}' appears twice")
            i += 1
            if m[2] and not m[2].startswith("#"):
                out[m[1]] = _scalar(m[2], where)
            elif i < len(lines) and (lines[i][1] > indent or lines[i][1] == indent and lines[i][2].startswith("- ")):
                out[m[1]], i = block(i, lines[i][1])
            else:
                raise RuleError(f"{where}: '{m[1]}' has no value")
        return out, i
    if not lines:
        raise RuleError(f"{name}: the file is empty")
    value, end = block(0, lines[0][1])
    if end != len(lines) or not isinstance(value, dict):
        raise RuleError(f"{name}:{lines[min(end, len(lines) - 1)][0]}: unexpected indentation")
    return value


class Rule(NamedTuple):
    id: str
    name: str
    severity: str
    where: tuple           # url, raw_url, headers
    method: tuple          # only these HTTP methods, or () for any
    status: tuple          # only these status codes, or () for any
    regex: object
    patterns: tuple
    owasp: tuple
    cve: tuple
    cwe: int
    mitre: tuple
    sign_of_success: str   # "", answered, failed_then_answered
    only_if_answered: bool
    meaning: str
    next_step: str
    author: str
    match: tuple           # test examples
    ignore: tuple
    path: str


RULE_FIELDS = {     # field: (type, required)
    "id": (str, True), "name": (str, True), "severity": (str, True), "where": (list, True),
    "method": (list, False), "status": (list, False),
    "patterns": (list, True), "meaning": (str, True), "next_step": (str, True), "author": (str, False),
    "owasp": (list, False), "cve": (list, False), "cwe": (str, False), "mitre": (list, False), "sign_of_success": (str, False),
    "only_if_answered": (str, False), "references": (list, False), "tests": (dict, False)}


def load_rule(path, attack):
    name = os.path.basename(path)
    try:
        with open(path, encoding="utf-8") as f:
            d = read_rule_yaml(f.read(), name)
    except (OSError, UnicodeDecodeError) as e:
        raise RuleError(f"{name}: cannot be read: {e}")

    def need(ok, problem):
        if not ok:
            raise RuleError(f"{name}: {problem}")
    for key in d:
        need(key in RULE_FIELDS, f"unknown field '{key}'. Known fields: {', '.join(RULE_FIELDS)}")
    for key, (kind, required) in RULE_FIELDS.items():
        need(key in d or not required, f"the field '{key}' is missing")
        need(key not in d or isinstance(d[key], kind),
             f"'{key}' must be " + {str: "a single value", list: "a list", dict: "a group"}[kind])
    need(re.match(r"^[a-z][a-z0-9_]{2,49}$", d["id"]), "'id' takes 3 to 50 lower-case letters, digits and _")
    need(d["severity"] in SEVERITIES[:4], f"'severity' must be one of {', '.join(SEVERITIES[:4])}")
    need(d["where"] and set(d["where"]) <= {"url", "raw_url", "headers"}, "'where' takes url, raw_url and headers")
    for m in d.get("method", []):
        need(re.match(r"^[A-Z-]{2,20}$", m), f"'{m}' is not an HTTP method in capitals, such as PROPFIND")
    for x in d.get("status", []):
        need(re.match(r"^[1-5]\d\d$", x), f"'{x}' is not an HTTP status code")
    need("headers" not in d["where"] or not (d.get("method") or d.get("status")),
         "'method' and 'status' work with url and raw_url only")
    codes = {o[0] for o in OWASP}
    for c in d.get("owasp", []):
        need(c in codes, f"'{c}' is not an OWASP Top 10:2025 code (A01 to A10)")
    for c in d.get("cve", []):
        need(re.match(r"^CVE-\d{4}-\d{4,7}$", c), f"'{c}' is not a CVE number such as CVE-2021-41773")
    for t in d.get("mitre", []):
        need(t in attack["techniques"], f"'{t}' is not in MITRE ATT&CK v{attack['version']}, or it was revoked")
    need(re.match(r"^\d{0,5}$", d.get("cwe", "")), "'cwe' takes only the number, such as 89")
    need(d.get("sign_of_success", "answered") in ("answered", "failed_then_answered"),
         "'sign_of_success' must be answered or failed_then_answered")
    need(d.get("only_if_answered", "true") in ("true", "false"), "'only_if_answered' must be true or false")
    tests = d.get("tests", {})
    need(set(tests) <= {"match", "ignore"} and all(isinstance(v, list) for v in tests.values()),
         "'tests' takes two lists, match and ignore")
    need(d["patterns"], "'patterns' is empty")
    for n, pat in enumerate(d["patterns"], 1):
        try:
            empty = re.compile(pat, re.I | re.S).search("")
        except re.error as e:
            need(False, f"pattern {n} is not a valid regular expression: {e}")
        need(pat and not empty, f"pattern {n} matches empty text, so it would match every request")
        need(not re.search(r"\(\?P[<=]|\(\?[aiLmsux-]+[:)]|(?<!\\)(?:\\\\)*\\[1-9]", pat),
             f"pattern {n} uses a named group, a flag or a back-reference, which rules do not support")
    regex = re.compile("|".join(f"(?:{x})" for x in d["patterns"]), re.I | re.S)
    return Rule(d["id"], d["name"], d["severity"], tuple(d["where"]), tuple(d.get("method", [])),
                tuple(int(x) for x in d.get("status", [])), regex, tuple(d["patterns"]),
                tuple(d.get("owasp", [])), tuple(d.get("cve", [])), int(d.get("cwe") or 0), tuple(d.get("mitre", [])),
                d.get("sign_of_success", ""), d.get("only_if_answered") == "true", d["meaning"], d["next_step"],
                d.get("author", ""), tuple(tests.get("match", [])), tuple(tests.get("ignore", [])), path)


def rules_folder():
    """The rules folder beside this script, or where pip put it."""
    here = os.path.dirname(os.path.realpath(__file__))
    for base in (here, os.path.join(sys.prefix, "share", "axtopsy"),
                 os.path.join(site.getuserbase(), "share", "axtopsy")):
        if os.path.isfile(os.path.join(base, "rules", "mitre_attack.json")):
            return os.path.join(base, "rules")
    raise RuleError(f"the rules folder is missing. It belongs next to axtopsy.py, in {here}")


def rule_files(path):
    if os.path.isfile(path):
        return [path]
    if not os.path.isdir(path):
        raise RuleError(f"no such rule file or folder: {path}")
    found = [os.path.join(root, n) for root, _, names in os.walk(path) for n in names
             if n.lower().endswith((".yml", ".yaml")) and not n.startswith((".", "_"))]
    if not found:
        raise RuleError(f"no rule files (.yml) in {path}")
    return sorted(found)


class RuleSet:
    """All loaded rules. A rule from --rules replaces the built-in rule with the same id."""
    def __init__(self, extra=(), disabled=()):
        folder = rules_folder()
        with open(os.path.join(folder, "mitre_attack.json"), encoding="utf-8") as f:
            self.attack = json.load(f)
        self.folder, self.rules, self.custom, problems = folder, {}, set(), []
        for source in [folder, *extra]:
            batch = {}
            for path in rule_files(source):
                try:
                    rule = load_rule(path, self.attack)
                    if rule.id in batch:
                        raise RuleError(f"{os.path.basename(path)}: the id '{rule.id}' is already used by "
                                        f"{os.path.basename(batch[rule.id].path)}")
                    batch[rule.id] = rule
                except RuleError as e:
                    problems.append(str(e))
            self.rules.update(batch)
            if source != folder:
                self.custom |= set(batch)
        for i in disabled:
            if self.rules.pop(i, None) is None:
                problems.append(f"--disable-rule: there is no rule '{i}'; see --list-rules")
        if problems:
            raise RuleError("\n  ".join([f"{plural(len(problems), 'problem')} in the rules"] + problems))

    def tactic(self, technique):
        return MAIN_TACTIC.get(technique) or self.attack["techniques"][technique][1]

    def fingerprint(self):
        """Changes whenever the detection logic changes, so that a run can be repeated."""
        parts = [[r.id, r.severity, r.where, r.method, r.status, r.patterns, r.sign_of_success, r.only_if_answered]
                 for _, r in sorted(self.rules.items())]
        return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


def slow_spot(rule):
    """Time a rule on awkward text. Returns the text length that took too long, or 0."""
    seeds = [x for x in rule.match if x] + ["a", "../", "/", "=", "%25", " ", "(", "a=1&", "1 ", "' or "]
    for seed in seeds:
        for size in (24, 28, 32, 40, 64, 256, 1024, 4096, MAX_SCAN):
            text = "/" + (seed * (size // len(seed) + 1))[:size] + "\x00"
            t = time.perf_counter()
            rule.regex.search(text)
            if time.perf_counter() - t > 0.25:
                return size
    return 0


def split_example(rule, text):
    """Examples of rules with a method or status are written as 'METHOD /path STATUS'."""
    m = re.match(r"^([A-Z-]{2,20}) (.+) ([1-5]\d\d)$", text) if rule.method or rule.status else None
    return (m[1], m[2], int(m[3])) if m else ("GET", text, 200)


def test_rules(rules):
    """Check every rule against its own examples, ordinary requests and slow patterns."""
    bad = 0
    ordinary = []
    path = os.path.join(rules.folder, "ordinary_requests.txt")
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            ordinary = [x.rstrip("\r\n") for x in f if x.strip() and not x.startswith("#")]
    for rule in sorted(rules.rules.values(), key=lambda x: x.path):
        scan, problems = Scanner([rule]), []

        def hits(text):
            in_url = "url" in rule.where or "raw_url" in rule.where
            method, uri, status = split_example(rule, text)
            return bool(in_url and scan.request(uri, method, status) or "headers" in rule.where and scan.header(text))
        if not rule.author:
            problems.append("the field 'author' is missing")
        if len(rule.match) < 2 or len(rule.ignore) < 2:
            problems.append("needs at least 2 examples under tests: match, and 2 under tests: ignore")
        if os.path.splitext(os.path.basename(rule.path))[0] != rule.id:
            problems.append(f"the file should be named {rule.id}.yml, like its id")
        problems += [f"should match, but does not: {x}" for x in rule.match if not hits(x)]
        problems += [f"should be ignored, but matches: {x}" for x in rule.ignore if hits(x)]
        problems += [f"false alarm on an ordinary request: {x}" for x in ordinary if hits(x)]
        for n, pat in enumerate(rule.patterns, 1):
            one = re.compile(pat, re.I | re.S)
            texts = [t for x in (split_example(rule, y)[1] for y in rule.match) for t in (x, decode(x), COMMENT_RE.sub(" ", decode(x).replace("+", " ")))]
            if rule.id in rules.custom and not any(one.search(t) for t in texts):
                problems.append(f"pattern {n} is not covered by any example under tests: match")
        size = slow_spot(rule)
        if size:
            problems.append(f"too slow on {size} characters; avoid nested repeats such as (a+)+ and use limits like {{0,80}}")
        print(f"{'FAIL' if problems else 'ok':<5} {rule.id}" + "".join(f"\n        {visible(x)}" for x in problems))
        bad += bool(problems)
    print(f"\n{plural(len(rules.rules), 'rule')} checked, {bad} with problems")
    return bad


def list_rules(rules):
    for r in sorted(rules.rules.values(), key=lambda x: (SEV_RANK[x.severity], x.id)):
        print(f"{r.id:<20} {r.severity:<9} {' '.join(r.owasp) or '-':<8} {' '.join(r.mitre) or '-':<20} {r.name}"
              + (f" ({', '.join(r.cve)})" if r.cve else "") + ("  [custom]" if r.id in rules.custom else ""))
    print(f"\n{plural(len(rules.rules), 'rule')} from {rules.folder}")


SCANNER_RE = re.compile(
    r"sqlmap|nikto|ffuf|fuzz faster|gobuster|dirbuster|dirb\b|dirsearch|feroxbuster|wfuzz|nuclei|"
    r"nmap|masscan|zgrab|zmap|wpscan|joomscan|acunetix|netsparker|invicti|nessus|openvas|qualys|"
    r"burp|owasp|\bzap\b|arachni|w3af|skipfish|whatweb|hydra|havij|jaeles|commix|xsser|metasploit|"
    r"censys|shodan|expanse|internetmeasurement|l9explore|katana|httpx", re.I)
SCRIPT_RE = re.compile(
    r"^(?:curl|wget|python|go-http|java/|okhttp|libwww|lwp|perl|ruby|php|axios|node|aiohttp|"
    r"apache-httpclient|httpie|winhttp|powershell|scrapy|guzzle)|python-requests|powershell|headless", re.I)
CRAWLER_RE = re.compile(r"bot\b|bot/|crawl|spider|slurp|facebookexternalhit|preview", re.I)
LOGIN_RE = re.compile(
    r"(?<![a-z])(?:user|admin|do|member|customer|process|ajax)?[-_]?(?:log[-_]?(?:in|on)|sign[-_]?in)(?![a-z])|"
    r"/auth(?:enticate)?/?$|xmlrpc\.php|/owa/auth|j_security_check|"
    r"(?<![a-z])(?:otp|totp|2fa|mfa)(?![a-z])|verify[-_]?(?:otp|code|pin)(?![a-z])", re.I)
GET_LOGIN_RE = re.compile(r"[?&](?:password|passwd|pass|pwd)=", re.I)
APP_SCRIPT_RE = re.compile(r"\.(?:php\d?|phtml|phar|aspx?|ashx|asmx|jspx?|cfm)(?=$|/)", re.I)
# Scripts that are often called by one machine with POST: schedulers, payment callbacks, APIs.
MACHINE_RE = re.compile(r"cron|webhook|callback|ipn\b|notify|api\b|rpc|soap|wsdl|ajax|graphql|upload", re.I)
SLEEP_RE = re.compile(r"(?:sleep\s*\(|waitfor\s+delay\s*['\"]\d+:\d+:|receive_message\s*\([^,]*,)\s*(\d{1,3})", re.I)
# Rules for files that some sites publish on purpose. Many visitors opening one means that it is public.
FILE_RULES = {"log_file", "sensitive_file", "private_key", "supply_chain", "debug_endpoint"}
STATIC_RE = re.compile(r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|mp4|webm)$", re.I)
APACHE_ESC_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
IIS_U_RE = re.compile(r"%u([0-9a-fA-F]{4})")
COMMENT_RE = re.compile(r"/\*[^*]{0,200}\*/")
MYSQL_COMMENT_RE = re.compile(r"/\*!\d*([^*]{0,200})\*/")       # MySQL runs what is inside these
SECRET_RE = re.compile(
    r"[?&;](password|passwd|pwd|access_token|auth_token|api_?key|client_secret|secret|session_?id|jsessionid|"
    r"phpsessid|jwt)=[^&]{4,}|=(eyJ)[\w-]{8,}\.eyJ[\w-]{8,}\.", re.I)
REDIRECT_RE = re.compile(
    r"[?&](?:url|next|redir\w*|return\w*|dest(?:ination)?|continue|goto|target|rurl)="
    r"(?:https?:)?[/\\]{2,}([^/\\?&#:]{3,200})", re.I)
SMUGGLE_RE = re.compile(r"^(?!GET$|POST$|HEAD$|PUT$)[A-Z0-9]{1,4}(?:GET|POST|HEAD|PUT)$")
PAGING = {"page", "p", "pg", "paged", "offset", "start", "limit", "per_page", "size", "year", "month", "day",
          "v", "ver", "t", "ts", "_", "width", "w", "h", "height"}
ORACLE_RE = re.compile(r"^(?:[0-9a-fA-F]{32,}|[\w+/=-]{22,})$")
NORMAL_METHODS = {"GET", "HEAD", "POST", "OPTIONS", ""}
MISS = {400, 403, 404, 405, 406, 410, 414, 501}


def decode(s):
    """Undo log escaping and up to three layers of URL encoding."""
    s = s[:MAX_SCAN]
    if "\\" in s:
        s = APACHE_ESC_RE.sub(lambda m: chr(int(m[1], 16)), s).replace('\\"', '"')
    for _ in range(3):
        if "%" not in s:
            break
        t = unquote(IIS_U_RE.sub(lambda m: chr(int(m[1], 16)), s), errors="replace")
        if t == s:
            break
        s = t
    return s


def ua_class(ua):
    if not ua:
        return "empty"
    if SCANNER_RE.search(ua):
        return "scanner"
    if SCRIPT_RE.search(ua):
        return "script"
    if CRAWLER_RE.search(ua):
        return "claims crawler"
    return "browser-like"


class Scanner:
    """Runs the rules once per distinct string."""
    def __init__(self, rules):
        rules = list(rules)
        # Rules with a method or status depend on the request, so they are not cached by address.
        self.special = [r for r in rules if r.method or r.status]
        self.methods = {m for r in self.special for m in r.method}
        self.statuses = {x for r in self.special for x in r.status}
        pick = lambda place: [(r.id, r.regex) for r in rules if place in r.where and not (r.method or r.status)]
        self.on_url, self.on_raw, self.on_header = pick("url"), pick("raw_url"), pick("headers")
        self.urls, self.hdrs = {}, {}

    def url(self, uri):
        got = self.urls.get(uri)
        if got is None:
            text = decode(uri)
            flat = COMMENT_RE.sub(" ", MYSQL_COMMENT_RE.sub(r" \1 ", text.replace("+", " ")))
            raw = uri[:MAX_SCAN]
            got = tuple(dict.fromkeys([i for i, rx in self.on_url if rx.search(flat)]
                                      + [i for i, rx in self.on_raw if rx.search(raw)]))
            self.urls[uri] = got
        return got

    def request(self, uri, method, status):
        """All rules that match an address, including those limited to a method or status."""
        got = self.url(uri)
        if method in self.methods or status in self.statuses:
            text = decode(uri).replace("+", " ")
            got += tuple(r.id for r in self.special
                         if (not r.method or method in r.method) and (not r.status or status in r.status)
                         and r.regex.search(text if "url" in r.where else uri[:MAX_SCAN]))
        return got

    def header(self, value):
        got = self.hdrs.get(value)
        if got is None:
            flat = COMMENT_RE.sub(" ", decode(value))
            got = self.hdrs[value] = tuple(i for i, rx in self.on_header if rx.search(flat))
        return got


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------
def iso(ts):
    if ts is None:
        return ""
    return (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=int(ts))
            ).strftime("%Y-%m-%dT%H:%M:%SZ")


def counted(counter, limit=None, key="value"):
    return [{key: k if isinstance(k, (int, float)) else str(k), "count": n}
            for k, n in counter.most_common(limit)]


def path_of(uri):
    return uri.split("?", 1)[0]


def network(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "hostname"
    if a.is_loopback:
        return "loopback"
    if a.is_link_local:
        return "link-local"
    private = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
    if any(a in ipaddress.ip_network(n) for n in private if ipaddress.ip_network(n).version == a.version):
        return "internal"
    return "external"


def clusters(idx, events, gap):
    """Split time-ordered event indexes wherever the pause exceeds gap seconds."""
    out, cur, prev = [], [], None
    for i in idx:
        t = events[i].ts
        if prev is not None and t - prev > gap:
            out.append(cur)
            cur = []
        cur.append(i)
        prev = t
    if cur:
        out.append(cur)
    return out


def peak_rate(times, window):
    best = lo = 0
    for hi, t in enumerate(times):
        while t - times[lo] >= window:
            lo += 1
        best = max(best, hi - lo + 1)
    return best


class Analysis:
    def __init__(self, events, evidence, args, rules):
        self.rules = rules
        events.sort(key=lambda e: (e.ts, e.src, e.line))
        self.ev, self.evidence, self.args = events, evidence, args
        self.names = [os.path.basename(e["path"]) for e in evidence]
        if len(set(self.names)) < len(self.names):       # same name in two folders
            self.names = [os.path.join(os.path.basename(os.path.dirname(e["path"])),
                                       os.path.basename(e["path"])) for e in evidence]
        self.sus = bytearray(len(events))
        self.findings = []
        self.by_ip = defaultdict(list)
        for i, e in enumerate(events):
            self.by_ip[e.ip].append(i)

    # -- shared ------------------------------------------------------------
    def where(self, i):
        e = self.ev[i]
        return f"{self.names[e.src]}:{e.line}"

    def row(self, i):
        e = self.ev[i]
        d = {"time": iso(e.ts), "ip": e.ip, "method": e.method or "(malformed)", "uri": e.uri,
             "status": e.status, "size": e.size, "user_agent": e.ua, "evidence": self.where(i)}
        dec = decode(e.uri)
        if dec != e.uri:
            d["uri_decoded"] = dec
        for key, value in (("site", e.host), ("connection_ip", e.peer), ("forwarded_for", e.chain), ("substatus", e.sub)):
            if value:
                d[key] = value
        if e.ms >= 0:
            d["time_taken_ms"] = e.ms
        if e.ref:
            d["referer"] = e.ref
        if e.user:
            d["user"] = e.user
        return d

    def techniques(self, ids):
        return [{"id": t, "name": self.rules.attack["techniques"][t][0], "tactic": self.rules.tactic(t)}
                for t in dict.fromkeys(ids)]

    def find(self, sev, kind, ip, title, detail, start, end, count, idx, tags=None, guide=None, worked=False, more="", cve=()):
        codes, cwe = tags or TITLE_TAGS.get(title, ("", 0))
        ids, means, check = guide or GUIDE.get(title, METHOD_GUIDE)
        self.findings.append({
            "severity": sev, "type": kind, "ip": ip, "title": title, "owasp": codes.split(),
            "cwe": f"CWE-{cwe}" if cwe else "", "cve": list(cve), "mitre": self.techniques((ids + " " + more).split()),
            "sign_of_success": worked, "detail": detail, "meaning": means, "next_step": check,
            "start": iso(start), "end": iso(end), "count": count, "evidence": [self.where(i) for i in idx[:5]],
            "samples": [self.row(i) for i in list(dict.fromkeys(idx))[:5]]})

    def run(self, gaps):
        self.gaps = gaps
        self.attacks()
        self.fuzzing()
        self.bruteforce()
        self.access_control()
        self.distributed_logins()
        self.weaknesses()
        self.scattered_scans()
        self.rare_scripts()
        self.data_volume()
        self.floods()
        self.clients()
        self.misc()
        self.log_integrity()
        self.finish_findings()
        self.findings.sort(key=lambda f: (SEV_RANK[f["severity"]], f["start"]))
        for n, f in enumerate(self.findings, 1):
            f["id"] = n

    # -- signatures --------------------------------------------------------
    def attacks(self):
        scan, groups = Scanner(self.rules.rules.values()), defaultdict(list)
        self.rules_by_ip = defaultdict(Counter)
        for i, e in enumerate(self.ev):
            in_url = scan.request(e.uri, e.method, e.status) if e.uri else ()
            in_hdr = (scan.header(e.ua) if e.ua else ()) + (scan.header(e.ref) if e.ref else ())
            if in_url or in_hdr:
                self.sus[i] = 1
                for rule in dict.fromkeys(in_url + in_hdr):
                    groups[rule, e.ip].append((i, rule not in in_url))
        self.attack_groups, listed = [], defaultdict(list)
        public = self.public_files(groups)
        for (rule, ip), hits in groups.items():
            info = self.rules.rules[rule]
            name, sev = info.name, info.severity
            idx = [i for i, _ in hits]
            self.rules_by_ip[ip][rule] = len(idx)
            ok = [i for i in idx if 200 <= self.ev[i].status < 300]
            in_header = any(h for _, h in hits)
            eff = sev
            if not ok and not in_header and sev != "low":
                eff = SEVERITIES[SEV_RANK[sev] + 1]
            # Show requests that got a 2xx first: they need checking first.
            shown = (ok + [i for i in idx if i not in set(ok[:10])])[:10]
            self.attack_groups.append({
                "severity": eff, "rule": rule, "name": name, "owasp": list(info.owasp),
                "cwe": f"CWE-{info.cwe}" if info.cwe else "", "cve": list(info.cve), "mitre": self.techniques(info.mitre), "ip": ip, "count": len(idx),
                "answered_2xx": len(ok), "first_seen": iso(self.ev[idx[0]].ts),
                "last_seen": iso(self.ev[idx[-1]].ts),
                "statuses": counted(Counter(self.ev[i].status for i in idx)),
                "samples": [self.row(i) for i in shown]})
            for i in idx:
                listed[i].append(rule)
            if info.only_if_answered and not ok or (rule, ip) in public:
                continue
            note = (f"{len(ok):,} of {len(idx):,} answered with a 2xx status; check those responses first."
                    if ok else "None answered with a 2xx status.")
            if in_header:
                note += " Some were in the Referer or User-Agent, where the status says nothing about success."
            newest = max((int(c.split("-")[1]) for c in info.cve), default=0)
            early = newest > int(iso(self.ev[idx[-1]].ts)[:4]) + 1
            if early:
                eff = "low"
                note += f" The log is years older than {info.cve[0]}, so this is probably something else that looks alike."
            slow = [i for i in ok if self.ev[i].ms >= 0 and (m := SLEEP_RE.search(decode(self.ev[i].uri).replace("+", " ")))
                    and int(m[1]) >= 2 and self.ev[i].ms >= int(m[1]) * 900]
            if slow:
                e = self.ev[slow[0]]
                note += (f" {plural(len(slow), 'answer')} took as long as the payload asked the database to wait, first {e.ms / 1000:.1f} s at "
                         f"{iso(e.ts)}: the injection probably worked.")
                shown = (slow + [i for i in shown if i not in slow])[:10]
            # Errors first and then a 2xx on the same page: the attacker found the right depth.
            cracked = []
            if info.sign_of_success == "failed_then_answered":
                failed = {path_of(self.ev[i].uri): i for i in reversed(idx) if self.ev[i].status >= 400}
                cracked = [i for i in ok if failed.get(path_of(self.ev[i].uri), len(self.ev)) < i]
            if cracked:
                e = self.ev[cracked[0]]
                note += (f" Earlier tries on {path_of(e.uri)[:120]} failed, then {decode(e.uri)[-120:]} answered "
                         f"{e.status} at {iso(e.ts)}.")
                shown = (cracked + [i for i in shown if i not in cracked])[:10]
            self.find(eff, "attack", ip, name, note, self.ev[idx[0]].ts, self.ev[idx[-1]].ts, len(idx), shown,
                      (" ".join(info.owasp), info.cwe), (" ".join(info.mitre), info.meaning, info.next_step),
                      not early and (bool(cracked) or bool(slow) or bool(ok) and info.sign_of_success == "answered"), cve=info.cve)
        self.attack_groups.sort(key=lambda g: (SEV_RANK[g["severity"]], -g["count"]))
        limit = self.args.max_events
        self.attack_total = len(listed)
        # When the list has to be cut, keep the most severe requests rather than the earliest.
        rank = {k: SEV_RANK[x.severity] for k, x in self.rules.rules.items()}
        self.listed = listed
        keep = sorted(listed, key=lambda i: (min(rank[x] for x in listed[i]), i))[:limit]
        self.attack_events = [dict(self.row(i), rules=listed[i]) for i in sorted(keep)]

    def public_files(self, groups):
        """Merge harmless visits: one file that many addresses, each with nothing else against it, opened."""
        busy, visits = Counter(ip for _, ip in groups), defaultdict(list)
        for (rule, ip), hits in groups.items():
            paths = {path_of(self.ev[i].uri) for i, _ in hits}
            if (rule in FILE_RULES and busy[ip] == 1 and len(paths) == 1
                    and all(200 <= self.ev[i].status < 400 for i, _ in hits)):
                visits[rule, paths.pop()].append(ip)
        merged = set()
        for (rule, path), ips in visits.items():
            if len(ips) < 5:
                continue
            info, idx = self.rules.rules[rule], sorted(i for ip in ips for i, _ in groups[rule, ip])
            merged.update((rule, ip) for ip in ips)
            self.find("low", "attack", "", info.name, f"{path[:200]} was opened by {len(ips):,} addresses that did nothing else suspicious, "
                      "so it is probably public on purpose. Check that it holds nothing private.",
                      self.ev[idx[0]].ts, self.ev[idx[-1]].ts, len(idx), idx, (" ".join(info.owasp), info.cwe),
                      (" ".join(info.mitre), info.meaning, info.next_step))
        return merged

    # -- fuzzing -----------------------------------------------------------
    def fuzzing(self):
        a, ev = self.args, self.ev
        self.fuzz, self.covered = [], defaultdict(list)
        for ip, idx in self.by_ip.items():
            if len(idx) < a.fuzz_min:
                continue
            times = [ev[i].ts for i in idx]
            misses = [i for i in idx if ev[i].status in MISS]
            in_burst = set()
            # 1. Bursts of "not found": file and folder enumeration.
            for c in clusters(misses, ev, a.fuzz_gap):
                if len(c) < a.fuzz_min or len({path_of(ev[i].uri) for i in c}) < a.fuzz_min * 0.75:
                    continue
                lo = bisect.bisect_left(times, ev[c[0]].ts)
                hi = bisect.bisect_right(times, ev[c[-1]].ts)
                span = idx[lo:hi]
                if len(c) / len(span) < 0.3:
                    continue
                in_burst.update(c)
                self.session("content discovery", ip, span, idx, hi)
            # 2. Many payloads against one page. The status is often 200.
            pages = defaultdict(list)
            for i in idx:
                if "?" in ev[i].uri:
                    pages[path_of(ev[i].uri)].append(i)
            for page, pidx in pages.items():
                for c in clusters(pidx, ev, a.fuzz_gap):
                    queries = {ev[i].uri.split("?", 1)[1] for i in c}
                    if len(queries) < a.fuzz_min:
                        continue
                    dur = ev[c[-1]].ts - ev[c[0]].ts
                    flagged = sum(self.sus[i] for i in c)
                    if flagged < 5 and len(c) / max(dur, 1) < 1:
                        continue
                    # Plain numbers that work are paging or ID reading, checked elsewhere.
                    works = sum(200 <= ev[i].status < 400 for i in c)
                    names = {q.split("&")[0].split("=")[0] for q in queries}
                    if flagged < 5 and len(names) < len(queries) * 0.3 and works >= len(c) * 0.7 and all(
                            v.isdigit() for v in (q.split("&")[-1].partition("=")[2] for q in queries)):
                        continue
                    keys = Counter(q.split("&")[0].split("=")[0] for q in queries)
                    kind = ("parameter name fuzzing" if len(keys) >= len(queries) * 0.7
                            else "parameter value fuzzing")
                    hi = bisect.bisect_right(times, ev[c[-1]].ts)
                    self.session(kind, ip, c, idx, hi, page)
            # 3. Servers that answer 200 to everything hide 404 bursts.
            pages_only = [i for i in idx if not STATIC_RE.search(path_of(ev[i].uri))]
            for c in clusters(pages_only, ev, 10):
                dur = ev[c[-1]].ts - ev[c[0]].ts
                if (len({path_of(ev[i].uri) for i in c}) >= 100 and len(c) / max(dur, 1) >= 5
                        and not self.is_covered(ip, c)):
                    hi = bisect.bisect_right(times, ev[c[-1]].ts)
                    self.session("high-rate enumeration, few errors", ip, c, idx, hi)
            # 4. Low and slow: too spread out to form a burst.
            rest = [i for i in misses if i not in in_burst]
            distinct = {path_of(ev[i].uri) for i in rest}
            if len(distinct) >= a.fuzz_min and not self.is_covered(ip, rest):
                hi = bisect.bisect_right(times, ev[rest[-1]].ts)
                self.session("slow enumeration", ip, rest, idx, hi)
        self.fuzz.sort(key=lambda s: s["start"])
        for n, s in enumerate(self.fuzz, 1):
            s["id"] = n

    def is_covered(self, ip, c):
        lo, hi = self.ev[c[0]].ts, self.ev[c[-1]].ts
        for s, e in self.covered[ip]:
            if min(hi, e) - max(lo, s) > 0.5 * (hi - lo) or (s <= lo and hi <= e):
                return True
        return False

    def session(self, kind, ip, span, idx, after, page=None):
        ev = self.ev
        start, end = ev[span[0]].ts, ev[span[-1]].ts
        self.covered[ip].append((start, end))
        for i in span:
            self.sus[i] = 1
        statuses = Counter(ev[i].status for i in span)
        paths = Counter(path_of(ev[i].uri) for i in span)
        uas = Counter(ev[i].ua or "(empty)" for i in span)
        dirs, exts = Counter(), Counter()
        for p in paths:
            head, _, leaf = p.rstrip("/").rpartition("/")
            dirs[(head or "") + "/"] += 1
            if "." in leaf[1:]:
                exts["." + leaf.rsplit(".", 1)[1][:10]] += 1
        # "Found" = answers that differ from the bulk of the session.
        common_status = statuses.most_common(1)[0][0]
        found, seen = [], set()
        if page is None:
            for i in span:
                e = ev[i]
                if (e.status != common_status and e.status != 404 and e.status != 400
                        and (200 <= e.status < 400 or e.status in (401, 403, 405) or e.status >= 500)
                        and (e.uri, e.status) not in seen):
                    seen.add((e.uri, e.status))
                    found.append(i)
        else:
            shapes = Counter((ev[i].status, ev[i].size) for i in span)
            for i in span:
                key = (ev[i].status, ev[i].size)
                if shapes[key] <= max(2, len(span) * 0.02) and key not in seen:
                    seen.add(key)
                    found.append(i)
        good = {path_of(ev[i].uri) for i in found if 200 <= ev[i].status < 400} - {"/"}
        follow = [i for i in idx[after:] if path_of(ev[i].uri) in good] if page is None else []
        tools = sorted({m[0].lower() for u in uas if (m := SCANNER_RE.search(u))})
        dur = end - start
        times = [ev[i].ts for i in span]
        s = {
            "type": kind, "ip": ip, "start": iso(start), "end": iso(end),
            "duration_seconds": int(dur), "requests": len(span),
            "distinct_paths": len(paths), "avg_per_second": round(len(span) / (dur + 1), 2),
            "peak_per_second": peak_rate(times, 1),
            "target": page or dirs.most_common(1)[0][0],
            "tool_from_user_agent": ", ".join(tools),
            "statuses": counted(statuses), "methods": counted(Counter(ev[i].method for i in span)),
            "extensions_tried": counted(exts, 15), "user_agents": counted(uas, 20),
            "first_requests": [ev[i].uri for i in span[:15]],
            "different_answers_total": len(found),
            "different_answers": [self.row(i) for i in found[:100]],
            "follow_up_requests": len(follow),
            "follow_up_samples": [self.row(i) for i in follow[:20]],
            "evidence_first": self.where(span[0]), "evidence_last": self.where(span[-1])}
        self.fuzz.append(s)
        detail = (f"{len(span):,} requests in {human_time(dur)} under {s['target']}, peak {s['peak_per_second']}/s. "
                  f"{len(found):,} answers differed from the rest.")
        if follow:
            detail += f" The client came back to paths it had found ({plural(len(follow), 'request')})."
        self.find("high" if follow or good else "medium", "fuzzing", ip,
                  "Fuzzing: " + kind, detail, start, end, len(span),
                  (found[:3] if page is None else []) + [span[0], span[-1]], worked=bool(follow))

    # -- brute force -------------------------------------------------------
    def login_result(self, c):
        """Return (requests that may be a successful login, whether most tries look like failures, sure).

        A refusal is a 4xx, or a login form shown again with 200. Mostly redirects means that logins worked, or
        that the site redirects either way: then nothing is called a success."""
        ev = self.ev
        st = Counter(ev[i].status for i in c)
        base = st.most_common(1)[0][0]
        failed = 400 <= base < 500 or base == 200
        if not failed or st[base] / len(c) < 0.6:
            return [], failed, False
        before = 0
        odd = []
        for i in c:
            s = ev[i].status
            if s == base:
                before += 1
            elif before >= 5 and (300 <= s < 400 if base == 200 else 200 <= s < 400):
                odd.append(i)
        if odd:
            return odd, True, True
        if base == 200 and len(c) >= 20:           # same status either way: only the size can tell
            shapes = Counter(ev[i].size for i in c if ev[i].status == 200)
            size, n = shapes.most_common(1)[0]
            if n / len(c) >= 0.9 and 1 <= st[200] - n <= 3:
                return [i for i in c if ev[i].status == 200 and ev[i].size != size], True, False
        return [], True, False

    def bruteforce(self):
        ev, a = self.ev, self.args
        self.brute = []
        groups, had401 = defaultdict(list), set()
        for i, e in enumerate(ev):
            p = path_of(e.uri)
            if e.status == 401:
                had401.add((e.ip, p))
            if e.status == 401 or (e.method == "POST" and LOGIN_RE.search(p)) or GET_LOGIN_RE.search(e.uri):
                groups[e.ip, p] = []
        for i, e in enumerate(ev):
            k = (e.ip, path_of(e.uri))
            if k in groups and (e.method == "POST" or k in had401 or GET_LOGIN_RE.search(e.uri)):
                groups[k].append(i)
        for (ip, p), idx in groups.items():
            found = False
            for c in clusters(idx, ev, a.brute_gap):
                if len(c) >= a.brute_min:
                    found = self.brute_session(ip, p, c, False) or found
            # Too slow to form a session: count refusals over the whole log.
            refused = [i for i in idx if ev[i].status in (400, 401, 403, 422, 429)]
            if not found and (len(refused) >= max(30, 3 * a.brute_min) and len(refused) / len(idx) >= 0.8
                              or len(idx) >= 10 * a.brute_min and self.login_result(idx)[0]):
                self.brute_session(ip, p, idx, True)
        self.brute.sort(key=lambda b: b["start"])

    def brute_session(self, ip, p, c, slow):
        ev = self.ev
        odd, failed, sure = self.login_result(c)
        if not failed and len(c) < 5 * self.args.brute_min:
            return False                            # mostly redirects: people logging in from one office
        for i in c:
            self.sus[i] = 1
        st = Counter(ev[i].status for i in c)
        base = st.most_common(1)[0][0]
        start, end = ev[c[0]].ts, ev[c[-1]].ts
        self.brute.append({
            "ip": ip, "target": p, "start": iso(start), "end": iso(end),
            "duration_seconds": int(end - start), "attempts": len(c),
            "avg_per_second": round(len(c) / (end - start + 1), 2),
            "usual_status": base, "statuses": counted(st),
            "user_agents": counted(Counter(ev[i].ua or "(empty)" for i in c), 10),
            "possible_success": bool(odd), "different_answers_total": len(odd),
            "different_answers": [self.row(i) for i in odd[:20]],
            "evidence_first": self.where(c[0]), "evidence_last": self.where(c[-1])})
        detail = f"{len(c):,} attempts on {p}{' over ' + human_time(end - start) if slow else ''}, usual answer {base}."
        if odd and sure:
            detail += (f" After many failures, {len(odd):,} answered differently, first at {iso(ev[odd[0]].ts)}: "
                       "possible successful login.")
        elif odd:
            detail += (f" {len(odd):,} had a different size, first at {iso(ev[odd[0]].ts)}: possibly a successful login, "
                       "possibly only another message.")
        elif not failed:
            detail += " All were redirected, so the log cannot show which ones worked. Could be many people behind one address."
        self.find("critical" if odd and sure else "high" if odd else "medium", "brute force", ip, "Login brute force",
                  detail, start, end, len(c), odd[:3] + [c[0], c[-1]],
                  worked=bool(odd), more="T1078" if odd else "")
        return True

    # -- OWASP checks that need more than one request ------------------------
    def spread(self, title, sev, ip, detail, idx, tags, mark=True):
        """Finding built from time-ordered event indexes."""
        if mark:
            for i in idx:
                self.sus[i] = 1
        self.find(sev, "owasp check", ip, title, detail, self.ev[idx[0]].ts, self.ev[idx[-1]].ts,
                  len(idx), idx, tags,
                  worked=title.startswith("Refused path"))

    @staticmethod
    def canonical(raw_path):
        """The path a lenient server or proxy might end up serving."""
        p = re.sub(r";[^/]*", "", decode(raw_path).lower().replace("\\", "/"))
        out = []
        for part in p.split("/"):
            part = part.strip(" \t\r\n\x00")
            if part == "..":
                if out:
                    out.pop()
            elif part not in ("", "."):
                out.append(part)
        return "/" + "/".join(out)

    def access_control(self):
        ev, a = self.ev, self.args
        own = {m[1].lower() for e in ev if e.ref and STATIC_RE.search(path_of(e.uri))
               and (m := re.match(r"https?://([^/:]+)", e.ref))}
        redirects = defaultdict(list)
        for ip, idx in self.by_ip.items():
            blocked, bypass, ids, oracle = {}, [], defaultdict(list), defaultdict(list)
            for i in idx:
                e = ev[i]
                path, _, query = e.uri.partition("?")
                # Refused, then served through another spelling of the same path.
                if e.status in (401, 403):
                    blocked.setdefault(self.canonical(path), (path, e.ts))
                elif blocked and 200 <= e.status < 300:
                    old = blocked.get(self.canonical(path))
                    if old and old[0].rstrip("/") != path.rstrip("/") and e.ts - old[1] <= 3600:
                        bypass.append(i)
                if "=" in query and "//" in decode(query):
                    m = REDIRECT_RE.search("?" + decode(query))
                    if m and m[1].lower() not in own and m[1].lower() != "localhost" and not m[1][0].isdigit():
                        redirects[ip].append(i)
                for q in query.split("&") if query else ():
                    k, _, v = q.partition("=")
                    if v.isdigit() and len(v) < 12 and k.lower() not in PAGING:
                        ids[path + "?" + k + "="].append((i, int(v)))
                    elif len(v) >= 22 and ORACLE_RE.match(unquote(v)):
                        oracle[path, k].append((i, unquote(v)))
                for m in re.finditer(r"(?<=/)\d{1,11}(?=/|$)", path):
                    ids[path[:m.start()] + "{id}" + path[m.end():]].append((i, int(m[0])))
            if bypass:
                self.spread("Refused path opened through another spelling", "high", ip,
                            f"Refused first, then answered 2xx, e.g. {ev[bypass[0]].uri[:120]}", bypass, ("A01", 863))
            for target, hits in ids.items():
                if len(hits) < a.id_min:
                    continue
                value = dict(hits)
                for c in clusters([i for i, _ in hits], ev, a.fuzz_gap):
                    ok = [i for i in c if 200 <= ev[i].status < 300]
                    nums = sorted({value[i] for i in ok})
                    if len(nums) < a.id_min:
                        continue
                    near = sum(y - x <= 2 for x, y in zip(nums, nums[1:]))
                    if near / (len(nums) - 1) >= 0.7:
                        crawler = ua_class(ev[c[0]].ua) == "claims crawler"
                        self.spread("Object IDs read in sequence", "low" if crawler else "medium", ip,
                                    f"{len(nums):,} IDs from {nums[0]} to {nums[-1]} answered 2xx at {target[:120]}. "
                                    + ("The client says it is a crawler. " if crawler else "")
                                    + "Serious if these records belong to different users (IDOR).", c, ("A01", 639))
            for (path, key), hits in oracle.items():
                sizes = Counter(len(v) for _, v in hits)
                size, n = sizes.most_common(1)[0]
                same = [(i, v) for i, v in hits if len(v) == size]
                if n < 100 or len({v for _, v in same}) < 100:
                    continue
                # Padding-oracle tools change a few bytes of one ciphertext at a time.
                alike = sum(sum(x != y for x, y in zip(u[1], v[1])) <= size * 0.25
                            for u, v in zip(same, same[1:]))
                if alike / (n - 1) >= 0.8:
                    self.spread("Padding-oracle pattern", "high", ip,
                                f"{n:,} near-identical {size}-character values for {key} on {path[:120]}.",
                                [i for i, _ in same], ("A04", 327))
        for ip, idx in redirects.items():
            sent = [i for i in idx if 300 <= ev[i].status < 400]
            self.spread("Redirect parameter pointing to another site", "medium" if sent else "low", ip,
                        f"{len(sent):,} of {len(idx):,} answered with a redirect. Normal for single sign-on; "
                        "otherwise check for an open redirect.", idx, ("A01", 601), mark=False)

    def distributed_logins(self):
        """Few tries each from many addresses: spraying or credential stuffing."""
        ev, a = self.ev, self.args
        posts = defaultdict(list)
        for i, e in enumerate(ev):
            if e.method == "POST" and LOGIN_RE.search(path_of(e.uri)):
                posts[path_of(e.uri)].append(i)
        self.spray = []
        for path, idx in posts.items():
            # Form logins usually answer 200 on failure and redirect on success.
            redirects = any(300 <= ev[i].status < 400 for i in idx)
            bad = lambda i: ev[i].status in (401, 403, 429) or (redirects and ev[i].status == 200)
            for c in clusters(idx, ev, a.brute_gap):
                is_bad = bad
                per = Counter(ev[i].ip for i in c)
                c = [i for i in c if per[ev[i].ip] < a.brute_min]
                fails = [i for i in c if is_bad(i)]
                ips = {ev[i].ip for i in fails}
                if not fails and c:
                    # A site that answers 200 to everything: one tool and one answer size give it away.
                    (size, n), = Counter((ev[i].status, ev[i].size) for i in c).most_common(1)
                    (_, tool), = Counter(ev[i].ua for i in c).most_common(1)
                    if size[0] == 200 and n / len(c) >= 0.8 and tool / len(c) >= 0.9 and len(per) >= 2 * a.spray_ips:
                        fails = [i for i in c if (ev[i].status, ev[i].size) == size]
                        same, ips = set(fails), {ev[i].ip for i in fails}
                        is_bad = same.__contains__
                if len(ips) < a.spray_ips or len(fails) < a.spray_ips * 2 or len(fails) / len(c) < 0.7:
                    continue
                good = [i for i in c if ev[i].ip in ips and 200 <= ev[i].status < 400 and not is_bad(i)]
                ua, n = Counter(ev[i].ua or "(empty)" for i in c).most_common(1)[0]
                for i in c:
                    self.sus[i] = 1
                self.spray.append({
                    "target": path, "start": iso(ev[c[0]].ts), "end": iso(ev[c[-1]].ts), "attempts": len(c),
                    "failed": len(fails), "ip_count": len(ips), "ips": counted(Counter(ev[i].ip for i in c), key="ip"),
                    "top_user_agent": ua, "top_user_agent_share": round(n / len(c), 2),
                    "possible_success": bool(good), "different_answers": [self.row(i) for i in good[:20]]})
                self.find("high" if good else "medium", "spraying", "", "Password spraying or credential stuffing",
                          f"{len(fails):,} failed logins on {path} from {len(ips):,} addresses, each under "
                          f"{a.brute_min} tries. {plural(len(good), 'answer')} from those addresses may be a successful login.",
                          ev[c[0]].ts, ev[c[-1]].ts, len(c), good[:2] + c[:3], ("A07", 307),
                          worked=bool(good), more="T1078" if good else "")

    def weaknesses(self):
        """Signs of a weak application, grouped by page instead of by client."""
        ev, a = self.ev, self.args
        secrets, plain, users = defaultdict(list), defaultdict(list), defaultdict(list)
        total, failed, smuggled = Counter(), defaultdict(list), defaultdict(list)
        by_client, by_attack = defaultdict(list), defaultdict(list)
        for i, e in enumerate(ev):
            path = path_of(e.uri)
            total[path] += 1
            if e.status >= 500:
                failed[path].append(i)
                by_client[e.ip].append(i)
                if self.sus[i]:
                    by_attack[e.ip].append(i)
            if not self.sus[i] and 200 <= e.status < 400 and "=" in e.uri:
                m = SECRET_RE.search(e.uri)
                if m:
                    secrets[path.split(";")[0], "JWT" if m[2] else m[1].lower()].append(i)
            if e.method == "POST" and LOGIN_RE.search(path) and e.ref.startswith("http://"):
                plain[path].append(i)
            word = e.method or e.uri.split(" ", 1)[0]
            if len(word) < 9 and SMUGGLE_RE.match(word):
                smuggled[e.ip].append(i)
            if e.user:
                users[e.user].append(i)
        for (path, key), idx in secrets.items():
            self.spread("Secret in the URL", "medium", "", f"{key} was sent in the address of {path[:120]}. "
                        "It is now in this log, browser histories and maybe Referer headers.", idx, ("A06", 598), False)
        for path, idx in plain.items():
            if len({ev[i].ip for i in idx}) >= 2:
                self.spread("Login page served over plain HTTP", "medium", "",
                            f"The Referer of {len(idx):,} logins to {path[:120]} starts with http://.",
                            idx, ("A04", 319), False)
        for ip, idx in smuggled.items():
            self.spread("Request smuggling residue", "high", ip,
                        "The method has stray characters in front, e.g. GPOST: a sign of desynchronised requests.",
                        idx, ("A06", 444))
        for ip, idx in by_attack.items():
            self.spread("Attack input caused server errors", "medium", ip,
                        f"{len(idx):,} suspicious requests answered with 5xx. Check the application log for "
                        "stack traces and database errors at these times.", idx, ("A10", 755))
        for ip, idx in by_client.items():
            rest = [i for i in idx if not self.sus[i]]
            for c in clusters(rest, ev, a.fuzz_gap):
                if len(c) >= a.fuzz_min:
                    self.spread("Client causing many server errors", "medium", ip,
                                "A burst of 5xx answers. Could be an attack in request bodies, or an outage.",
                                c, ("A10", 755), False)
        for path, idx in failed.items():
            if len(idx) >= a.fuzz_min and len(idx) / total[path] >= 0.2 and len({ev[i].ip for i in idx}) >= 3:
                self.spread("Page fails often", "low", "", f"{path[:120]} answered 5xx to {len(idx):,} of "
                            f"{total[path]:,} requests, from several clients.", idx, ("A10", 755), False)
        for user, idx in users.items():
            nets = lambda i: ".".join(ev[i].ip.split(".")[:2]) if "." in ev[i].ip else ev[i].ip[:9]
            lo = 0
            window = Counter()
            for hi, i in enumerate(idx):
                window[nets(i)] += 1
                while ev[i].ts - ev[idx[lo]].ts > 3600:
                    window[nets(idx[lo])] -= 1
                    window += Counter()
                    lo += 1
                if len(window) >= 3:
                    self.spread("One account used from several networks", "medium", "",
                                f"{user[:80]}: {len(window)} different networks within an hour.",
                                idx[lo:hi + 1], ("A07", 287), False)
                    break

    def scattered_scans(self):
        """One tool asking for different missing files from many addresses, each too little to notice."""
        ev, a = self.ev, self.args
        by_ua, all_, covered = defaultdict(lambda: defaultdict(list)), defaultdict(Counter), {s["ip"] for s in self.fuzz}
        for i, e in enumerate(ev):
            all_[e.ua][e.ip] += 1
            if e.status in MISS and e.ip not in covered:
                by_ua[e.ua][e.ip].append(i)
        for ua, ips in by_ua.items():
            ips = {ip: x for ip, x in ips.items() if len(x) < a.fuzz_min and len(x) / all_[ua][ip] >= 0.6}
            idx = sorted(i for x in ips.values() for i in x)
            paths = {path_of(ev[i].uri) for i in idx}
            if len(ips) >= a.spray_ips and len(paths) >= max(100, 3 * a.fuzz_min) and len(paths) / len(idx) >= 0.7:
                self.spread("Scan spread over many addresses", "medium", "", f"{len(ips):,} addresses with the same User-Agent asked for "
                            f"{len(paths):,} different missing paths, each address only a few: {', '.join(list(ips)[:5])} and others. "
                            f"User-Agent: {ua[:120] or '(empty)'}", idx, ("A01", 425))

    def rare_scripts(self):
        """Web shells whatever their name: a script that almost nobody uses, driven by POST and never linked to."""
        ev = self.ev
        self.rare = {}
        pages = defaultdict(list)
        for i, e in enumerate(ev):
            p = path_of(e.uri)
            if APP_SCRIPT_RE.search(p):
                pages[p].append(i)
        visitors = {p: {ev[i].ip for i in idx} for p, idx in pages.items()}
        site = len(self.by_ip)
        flagged = {f["ip"] for f in self.findings if f["ip"] and SEV_RANK[f["severity"]] <= 1}
        for p, idx in pages.items():
            ok = [i for i in idx if 200 <= ev[i].status < 300]
            who = visitors[p]
            if (len(who) > 2 or len(ok) < 5 or site < 5 or LOGIN_RE.search(p) or MACHINE_RE.search(p)
                    or sum(ev[i].method == "POST" for i in ok) < 0.8 * len(ok) or any(ev[i].ref for i in ok)):
                continue
            self.rare[p] = who
            bad = who & flagged
            self.spread("Script used by only one or two addresses", "high" if bad else "medium", next(iter(who)) if len(who) == 1 else "",
                        f"{p[:160]} answered {len(ok):,} requests, nearly all POST and without a Referer, from {' and '.join(sorted(who))} only. "
                        + ("The same address also attacked the site. " if bad else "")
                        + "Web shells look like this; so do private APIs and scheduled jobs.", ok, ("A06", 434))

    def data_volume(self):
        """Much more data than others received, or one very large answer to an address that also attacked."""
        ev = self.ev
        flagged = {f["ip"] for f in self.findings if f["ip"] and SEV_RANK[f["severity"]] <= 1}
        total = {ip: sum(ev[i].size for i in idx) for ip, idx in self.by_ip.items()}
        usual = sorted(total.values())[len(total) // 2] if total else 0
        hits = []
        for ip, n in total.items():
            top = max(self.by_ip[ip], key=lambda i: ev[i].size)
            large = 50 << 20 if ip in flagged else 1 << 30
            if n >= large and (len(total) < 5 or n >= 20 * usual or ev[top].size >= large):
                hits.append((n, ip, top))
        for n, ip, top in sorted(hits, reverse=True)[:20]:
            idx = sorted((i for i in self.by_ip[ip] if ev[i].size >= ev[top].size / 10), key=lambda i: -ev[i].size)
            self.find("high" if ip in flagged else "medium", "data volume", ip, "Large amount of data sent to one address",
                      f"{human_bytes(n)} in {plural(len(self.by_ip[ip]), 'request')}; the usual amount per address is {human_bytes(usual)}. Largest: "
                      f"{path_of(ev[top].uri)[:120]}, {human_bytes(ev[top].size)}."
                      + (" The same address also attacked the site." if ip in flagged else ""),
                      min(ev[i].ts for i in idx), max(ev[i].ts for i in idx), len(idx), idx[:20], ("A01", 200))

    def floods(self):
        """A minute with far more traffic than usual that no single address explains."""
        ev = self.ev
        minutes = defaultdict(list)
        for i, e in enumerate(ev):
            minutes[int(e.ts // 60)].append(i)
        if len(minutes) < 10:
            return
        usual = sorted(map(len, minutes.values()))[len(minutes) // 2]
        hot = [m for m, x in minutes.items() if len(x) >= max(20 * usual, 5 * self.args.rate)]
        if not hot:
            return
        idx = [i for m in sorted(hot) for i in minutes[m]]
        ips = Counter(ev[i].ip for i in idx)
        if len(ips) >= 20 and ips.most_common(1)[0][1] / len(idx) < 0.25:
            top = max(len(minutes[m]) for m in hot)
            self.spread("Traffic flood from many addresses", "medium", "", f"Up to {top:,} requests a minute from {len(ips):,} addresses, against a usual "
                        f"{usual:,}. Could be an attack, or a campaign or news item.", idx, ("A06", 770), False)

    def sudden_silences(self):
        """Holes in a log that was busy right before and right after, even short ones."""
        ev, a = self.ev, self.args
        if len(ev) < 500 or a.ip or a.exclude_ip or a.site:
            return
        busy = sorted({int(e.ts // 60) for e in ev})
        for x, y in zip(ev, ev[1:]):
            if not 1200 <= y.ts - x.ts <= a.gap_hours * 3600:
                continue
            m, n = int(x.ts // 60), int(y.ts // 60)
            before = bisect.bisect_right(busy, m) - bisect.bisect_left(busy, m - 59)
            after = bisect.bisect_right(busy, n + 59) - bisect.bisect_left(busy, n)
            if before >= 54 and after >= 54:
                self.findings.append({
                    "severity": "medium", "type": "log integrity", "ip": "", "title": "Sudden silence in a busy log",
                    "owasp": ["A09"], "cwe": "CWE-778", "detail": f"No entries for {human_time(y.ts - x.ts)}, although nearly every minute "
                    "of the hour before and the hour after has some. Entries may have been deleted, or the server was down.",
                    "start": iso(x.ts), "end": iso(y.ts), "count": 1, "evidence": [f"{self.names[y.src]}:{y.line}"]})

    def log_integrity(self):
        ev, a, gaps = self.ev, self.args, self.gaps
        if ev and not (a.ip or a.exclude_ip):
            known = {(g["start"], g["end"]) for g in gaps}
            for x, y in zip(ev, ev[1:]):
                if y.ts - x.ts > a.gap_hours * 3600 and (iso(x.ts), iso(y.ts)) not in known:
                    gaps.append({"scope": "all files together", "start": iso(x.ts), "end": iso(y.ts),
                                 "hours": round((y.ts - x.ts) / 3600, 1),
                                 "evidence": f"{self.names[y.src]}:{y.line}"})
        self.sudden_silences()
        gaps.sort(key=lambda g: -g["hours"])
        for g in self.gaps:
            self.findings.append({
                "severity": "low", "type": "log integrity", "ip": "", "title": "Period with no log entries",
                "owasp": ["A09"], "cwe": "CWE-778", "detail": f"{g['hours']:,} hours without entries in {g['scope']}. "
                "Outage, rotation, a quiet site, or deleted entries.",
                "start": g["start"], "end": g["end"], "count": 1, "evidence": [g["evidence"]]})
        for f in self.evidence:
            if f.get("time_steps_back"):
                self.findings.append({
                    "severity": "low", "type": "log integrity", "ip": "", "title": "Clock steps back in the log",
                    "owasp": ["A09"], "cwe": "CWE-778", "detail": f"{f['time_steps_back']:,} entries are over 5 minutes "
                    "older than one before them. Clock change, joined files, or inserted entries.",
                    "start": f["first_entry"], "end": f["last_entry"], "count": f["time_steps_back"],
                    "evidence": [f["time_step_back_first"]]})

    def finish_findings(self):
        for f in self.findings:
            if "meaning" not in f:
                ids, f["meaning"], f["next_step"] = GUIDE[f["title"]]
                f.update(cve=[], mitre=self.techniques(ids.split()), sign_of_success=False, samples=[])

    def mitre_table(self):
        out = []
        for t in sorted({m["id"] for f in self.findings for m in f["mitre"]}):
            name, tactic = self.rules.attack["techniques"][t][0], self.rules.tactic(t)
            hits = [f for f in self.findings if any(m["id"] == t for m in f["mitre"])]
            if hits:
                out.append({"id": t, "name": name, "tactic": tactic, "findings": len(hits),
                            "highest_severity": hits[0]["severity"], "ip_count": len({f["ip"] for f in hits if f["ip"]}),
                            "url": "https://attack.mitre.org/techniques/" + t.replace(".", "/") + "/",
                            "finding_types": counted(Counter(f["title"] for f in hits))})
        return sorted(out, key=lambda m: self.rules.attack["tactics"].index(m["tactic"]))

    def attackers(self):
        """One story per address: what it did, in order."""
        who = defaultdict(list)
        for f in self.findings:
            if f["ip"]:
                who[f["ip"]].append(f)
        out = []
        for ip, fs in who.items():
            if SEV_RANK[fs[0]["severity"]] > 2:
                continue
            steps = sorted(fs, key=lambda f: (f["start"], SEV_RANK[f["severity"]]))
            tactics = {m["tactic"] for f in fs for m in f["mitre"]}
            out.append({"ip": ip, "highest_severity": fs[0]["severity"],
                        "sign_of_success": any(f["sign_of_success"] for f in fs),
                        "first_seen": steps[0]["start"], "last_seen": max(f["end"] for f in fs),
                        "requests": len(self.by_ip[ip]), "tactics": [t for t in self.rules.attack["tactics"] if t in tactics],
                        "after_success": self.aftermath(ip, steps), "related": self.related(ip),
                        "steps": [{"time": f["start"], "finding": f["id"], "severity": f["severity"], "title": f["title"],
                                   "count": f["count"], "sign_of_success": f["sign_of_success"]} for f in steps]})
        return sorted(out, key=lambda a: (not a["sign_of_success"], SEV_RANK[a["highest_severity"]],
                                          -len(a["steps"]), a["first_seen"]))

    def aftermath(self, ip, steps):
        """What the address could open after the first sign of success, ordinary requests included."""
        first = min((f["start"] for f in steps if f["sign_of_success"]), default="")
        if not first:
            return {}
        later = [i for i in self.by_ip[ip] if iso(self.ev[i].ts) >= first and 200 <= self.ev[i].status < 300
                 and not STATIC_RE.search(path_of(self.ev[i].uri))]
        pages, size = Counter(path_of(self.ev[i].uri) for i in later), Counter()
        for i in later:
            size[path_of(self.ev[i].uri)] += self.ev[i].size
        return {"requests": len(later), "bytes_sent": sum(size.values()),
                "pages": [{"path": p, "count": pages[p], "bytes": n} for p, n in size.most_common(8)]}

    def related(self, ip):
        """Other addresses that share something rare with this one."""
        if not hasattr(self, "rare_uas"):
            by_ua = defaultdict(set)
            for e in self.ev:
                by_ua[e.ua].add(e.ip)
            self.rare_uas = {ua: x for ua, x in by_ua.items() if ua and 2 <= len(x) <= 5 and len(self.by_ip) >= 4 * len(x)}
            self.shells = defaultdict(set)
            for f in self.findings:
                if "T1505.003" in {m["id"] for m in f["mitre"]}:
                    for p in {path_of(x["uri"]) for x in f["samples"]}:
                        self.shells[p] |= {f["ip"]} - {""}
            for p, who in self.rare.items():
                self.shells[p] |= who
            for e in self.ev:
                if e.status < 300 and path_of(e.uri) in self.shells:
                    self.shells[path_of(e.uri)].add(e.ip)
        out = {}
        for p, who in self.shells.items():
            if ip in who and len(who) <= 10:
                for x in who - {ip}:
                    out.setdefault(x, f"used {p[:100]} too")
        for ua in {self.ev[i].ua for i in self.by_ip[ip]}:
            for x in self.rare_uas.get(ua, set()) - {ip}:
                out.setdefault(x, "same rare User-Agent")
        return [{"ip": x, "why": why} for x, why in sorted(out.items())[:10]]

    def owasp_table(self):
        out = []
        for code, name, cover, looks, cannot in OWASP:
            hits = [f for f in self.findings if code in f["owasp"]]
            out.append({"code": code + ":2025", "name": name, "log_coverage": cover, "findings": len(hits),
                        "highest_severity": hits[0]["severity"] if hits else "",
                        "ip_count": len({f["ip"] for f in hits if f["ip"]}),
                        "finding_types": counted(Counter(f["title"] for f in hits)),
                        "looks_for": looks, "not_visible_in_access_logs": cannot})
        return out

    # -- clients -----------------------------------------------------------
    def clients(self):
        ev = self.ev
        uas = defaultdict(lambda: [Counter(), None, None])
        for e in ev:
            u = uas[e.ua]
            u[0][e.ip] += 1
            if u[1] is None:
                u[1] = e.ts
            u[2] = e.ts
        self.user_agents = [{
            "user_agent": ua or "(empty)", "class": ua_class(ua), "requests": sum(ips.values()),
            "ip_count": len(ips), "first_seen": iso(a), "last_seen": iso(b),
            "ips": counted(ips, key="ip")} for ua, (ips, a, b) in uas.items()]
        self.user_agents.sort(key=lambda u: -u["requests"])
        fuzz_ips = {s["ip"] for s in self.fuzz}
        self.ip_rows = []
        for ip, idx in self.by_ip.items():
            es = [ev[i] for i in idx]
            st, ua = Counter(e.status for e in es), Counter(e.ua or "(empty)" for e in es)
            peak = peak_rate([e.ts for e in es], 60)
            classes = {ua_class(e.ua) for e in {e.ua: e for e in es}.values()}
            if len(ua) >= self.args.ua_rotation:
                self.find("low", "user agents", ip, "Many User-Agents from one address",
                          f"{len(ua):,} different values. Could be rotation, or many people behind one address.",
                          es[0].ts, es[-1].ts, len(ua), idx)
            if peak >= self.args.rate and ip not in fuzz_ips:
                self.find("medium", "request rate", ip, "High request rate",
                          f"Peak of {peak:,} requests within 60 seconds.", es[0].ts, es[-1].ts, len(es), idx)
            if "scanner" in classes:
                hit = [i for i in idx if ua_class(ev[i].ua) == "scanner"]
                names = sorted({SCANNER_RE.search(ev[i].ua)[0].lower() for i in hit})
                self.find("medium", "scanner", ip, "Security scanner User-Agent",
                          "Names seen: " + ", ".join(names), ev[hit[0]].ts, ev[hit[-1]].ts, len(hit), hit)
            self.ip_rows.append({
                "ip": ip, "network": network(ip), "requests": len(es),
                "first_seen": iso(es[0].ts), "last_seen": iso(es[-1].ts),
                "bytes_sent": sum(e.size for e in es), "distinct_paths": len({path_of(e.uri) for e in es}),
                "suspicious_requests": sum(self.sus[i] for i in idx), "peak_per_minute": peak,
                "status_2xx": sum(n for s, n in st.items() if 200 <= s < 300),
                "status_3xx": sum(n for s, n in st.items() if 300 <= s < 400),
                "status_4xx": sum(n for s, n in st.items() if 400 <= s < 500),
                "status_5xx": sum(n for s, n in st.items() if s >= 500),
                "methods": counted(Counter(e.method or "(malformed)" for e in es)),
                "attack_rules": counted(self.rules_by_ip.get(ip, Counter())),
                "users": sorted({e.user for e in es if e.user})[:50],
                "user_agent_count": len(ua), "user_agents": counted(ua, 200)})
        worst = {}
        for f in self.findings:
            if f["ip"]:
                worst[f["ip"]] = min(worst.get(f["ip"], 9), SEV_RANK[f["severity"]])
        for r in self.ip_rows:
            r["highest_severity"] = SEVERITIES[worst[r["ip"]]] if r["ip"] in worst else ""
        self.ip_rows.sort(key=lambda r: -r["requests"])

    # -- everything else ---------------------------------------------------
    def misc(self):
        ev = self.ev
        odd = defaultdict(list)
        bad = defaultdict(list)
        for i, e in enumerate(ev):
            if e.method not in NORMAL_METHODS:
                odd[e.ip, e.method].append(i)
            elif not e.method:
                bad[e.ip].append(i)
        self.methods_odd = []
        for (ip, m), idx in odd.items():
            ok = [i for i in idx if 200 <= ev[i].status < 300]
            self.methods_odd.append({"ip": ip, "method": m, "count": len(idx), "answered_2xx": len(ok),
                                     "first_seen": iso(ev[idx[0]].ts), "last_seen": iso(ev[idx[-1]].ts),
                                     "samples": [self.row(i) for i in (ok or idx)[:5]]})
            if m in ("PUT", "MOVE", "COPY", "TRACE", "CONNECT", "DELETE", "DEBUG") and ok:
                self.find("medium", "method", ip, f"{m} request accepted",
                          "Normal for some APIs; otherwise check what was changed.",
                          ev[ok[0]].ts, ev[ok[-1]].ts, len(ok), ok, ("A02", 16))
        self.methods_odd.sort(key=lambda r: -r["count"])
        self.malformed = [{"ip": ip, "count": len(idx), "first_seen": iso(ev[idx[0]].ts),
                           "last_seen": iso(ev[idx[-1]].ts), "samples": [self.row(i) for i in idx[:5]]}
                          for ip, idx in sorted(bad.items(), key=lambda kv: -len(kv[1]))]
        big = sorted((i for i, e in enumerate(ev) if 200 <= e.status < 300 and e.size),
                     key=lambda i: -ev[i].size)[:50]
        self.largest = [self.row(i) for i in big]
        users = defaultdict(list)
        for i, e in enumerate(ev):
            if e.user:
                users[e.user].append(i)
        self.users = [{"user": u, "requests": len(idx), "first_seen": iso(ev[idx[0]].ts),
                       "last_seen": iso(ev[idx[-1]].ts),
                       "ips": counted(Counter(ev[i].ip for i in idx), 50, "ip")}
                      for u, idx in sorted(users.items(), key=lambda kv: -len(kv[1]))]
        self.timeline()

    def timeline(self):
        ev = self.ev
        self.buckets, self.bucket_seconds = [], 0
        if not ev:
            return
        lo, hi = ev[0].ts, ev[-1].ts
        for step in (1, 5, 10, 30, 60, 300, 600, 1800, 3600, 10800, 21600, 43200, 86400, 604800, 2592000, 31536000):
            if (hi - lo) / step <= 96:
                break
        self.bucket_seconds = step
        base = int(lo // step)
        n = int(hi // step) - base + 1
        tot, sus = [0] * n, [0] * n
        for i, e in enumerate(ev):
            b = int(e.ts // step) - base
            tot[b] += 1
            sus[b] += self.sus[i]
        self.buckets = [{"start": iso((base + b) * step), "requests": tot[b], "suspicious": sus[b]}
                        for b in range(n)]

    def shared_lines(self, warnings):
        """Warn when two files hold many of the same entries, e.g. a log and an older copy of it."""
        if len(self.evidence) < 2:
            return
        same, now, seen = Counter(), None, {}
        for e in self.ev:
            if e.ts != now:
                now, seen = e.ts, {}
            key = (e.ip, e.method, e.uri, e.status, e.size, e.ua)
            for src in seen.get(key, ()):
                if src != e.src:
                    same[min(src, e.src), max(src, e.src)] += 1
            seen.setdefault(key, set()).add(e.src)
        total = Counter(e.src for e in self.ev)
        for (a, b), n in same.most_common(5):
            if n >= 20 and n >= 0.1 * min(total[a], total[b]):
                warnings.append(f"{self.names[a]} and {self.names[b]} share {n:,} identical entries, which are counted twice. "
                                "If one is a copy of the other, leave it out.")

    def report(self, gaps, warnings, parser, started):
        ev, a = self.ev, self.args
        paths, missing, errors = Counter(), Counter(), Counter()
        for e in ev:
            p = path_of(e.uri)
            paths[p] += 1
            if e.status == 404:
                missing[p] += 1
            elif e.status >= 500:
                errors[p] += 1
        if parser.naive_times:
            warnings.append("Some timestamps had no time zone; they were read as UTC"
                            f"{a.assume_offset}. Change this with --assume-offset.")
        if a.xff:
            warnings.append(f"--xff was used: {parser.xff_used:,} addresses came from X-Forwarded-For, read from the right "
                            "past internal and trusted proxies. The connection address and full chain are kept in each request.")
            if parser.xff_refused:
                n, who = sum(parser.xff_refused.values()), parser.xff_refused.most_common(3)
                warnings.append(f"X-Forwarded-For was ignored on {plural(n, 'request')} because the sender is not a known proxy and could "
                                f"have made it up. Most came from {', '.join(ip for ip, _ in who)}. If that is your proxy, add --trusted-proxy.")
        else:
            top, idx = max(self.by_ip.items(), key=lambda x: len(x[1])) if ev else ("", [])
            if network(top) in ("internal", "loopback") and len(idx) >= 100 and len(idx) > len(ev) / 2:
                warnings.append(f"{top} is an internal address and sent {len(idx) * 100 // len(ev)}% of all requests. If it is a proxy or load "
                                "balancer, the real senders are hidden behind it: use --xff if the log has X-Forwarded-For.")
        if self.attack_total > len(self.attack_events):
            warnings.append(f"The list of attack requests in JSON and XML holds the {len(self.attack_events):,} most severe of "
                            f"{self.attack_total:,}. Findings and counts cover all of them. Raise the limit with --max-events.")
        self.shared_lines(warnings)
        if any(f["title"] == "Secret in the URL" for f in self.findings):
            warnings.append("The logs hold secrets in URLs, so this report does too. Handle it accordingly.")
        return {
            "report": {
                "tool": f"Axtopsy {VERSION}", "tool_sha256": sha256(os.path.abspath(__file__)), "case": a.case, "examiner": a.examiner,
                "generated": iso(time.time()), "host": platform.node(), "python": platform.python_version(),
                "command_line": " ".join(sys.argv), "time_zone": "UTC",
                "run_seconds": round(time.time() - started, 1),
                "settings": {"from": a.start_text or "", "to": a.end_text or "",
                             "only_ip": ", ".join(a.ip or []), "excluded_ip": ", ".join(a.exclude_ip or []),
                             "id_min": a.id_min, "spray_ips": a.spray_ips, "fuzz_min": a.fuzz_min, "fuzz_gap_seconds": a.fuzz_gap,
                             "brute_min": a.brute_min, "brute_gap_seconds": a.brute_gap,
                             "rate_per_minute": a.rate, "gap_hours": a.gap_hours,
                             "x_forwarded_for": a.xff, "trusted_proxies": ", ".join(a.trusted_proxy or []), "only_site": ", ".join(a.site or []), "assume_offset": a.assume_offset},
                "rules": {"count": len(self.rules.rules), "sha256": self.rules.fingerprint(),
                          "custom": sorted(self.rules.custom & set(self.rules.rules)), "disabled": a.disable_rule or []},
                "warnings": warnings},
            "evidence_files": self.evidence,
            "summary": {
                "requests": len(ev), "ip_addresses": len(self.by_ip), "user_agents": len(self.user_agents),
                "suspicious_requests": sum(self.sus), "bytes_sent": sum(e.size for e in ev),
                "first_request": iso(ev[0].ts) if ev else "", "last_request": iso(ev[-1].ts) if ev else "",
                "findings_by_severity": [{"value": s, "count": sum(f["severity"] == s for f in self.findings)}
                                         for s in SEVERITIES[:4]],
                "statuses": counted(Counter(e.status for e in ev)),
                "methods": counted(Counter(e.method or "(malformed)" for e in ev), 40)},
            "attackers": self.attackers(),
            "owasp_top_10": self.owasp_table(),
            "mitre_attack": {"version": self.rules.attack["version"], "techniques": self.mitre_table()},
            "findings": self.findings,
            "fuzzing_sessions": self.fuzz,
            "brute_force": self.brute,
            "distributed_logins": self.spray,
            "attack_groups": self.attack_groups,
            "attack_events_total": self.attack_total,
            "attack_events": self.attack_events,
            "ip_addresses": self.ip_rows,
            "user_agents": self.user_agents,
            "timeline": {"bucket_seconds": self.bucket_seconds, "buckets": self.buckets},
            "top_paths": counted(paths, 100), "top_missing_paths": counted(missing, 100),
            "server_error_paths": counted(errors, 100), "largest_responses": self.largest,
            "unusual_methods": self.methods_odd, "malformed_requests": self.malformed,
            "sites": counted(Counter(e.host for e in ev if e.host), 100, "site"),
            "authenticated_users": self.users, "log_gaps": gaps}


# --------------------------------------------------------------------------
# Output. Everything from the log is attacker-controlled, so it is escaped in
# every format, and control or text-direction characters are made visible.
# --------------------------------------------------------------------------
UNSAFE_RE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069"
                       "\ud800-\udfff\ufeff\ufffe\uffff]")


def visible(s):
    return UNSAFE_RE.sub(lambda m: f"\\x{ord(m[0]):02x}" if ord(m[0]) < 256 else f"\\u{ord(m[0]):04x}", str(s))


def plural(n, word, many=None):
    return f"{n:,} {word if n == 1 else many or word + 's'}"


def visible_lines(s):
    return "\n".join(visible(x) for x in s.split("\n"))


def human_time(sec):
    sec = int(sec)
    if sec < 60:
        return f"{sec}s"
    if sec < 3600:
        return f"{sec // 60}m {sec % 60}s"
    if sec < 86400:
        return f"{sec // 3600}h {sec % 3600 // 60}m"
    return f"{sec // 86400}d {sec % 86400 // 3600}h"


def human_bytes(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n:,.1f} {unit}"
        n /= 1024


def write_json(rep, path):
    with open(path, "w", encoding="utf-8", errors="backslashreplace") as f:
        json.dump(rep, f, indent=2, ensure_ascii=False)
        f.write("\n")


CSV_COLUMNS = ("datetime", "timestamp_desc", "message", "ip", "connection_ip", "site", "method", "uri", "status", "size", "time_taken_ms",
               "user_agent", "referer", "user", "suspicious", "rules", "evidence")


def write_csv(a, path):
    """Every request of every address with a finding of medium or higher, for Timesketch, Timeline Explorer or a spreadsheet."""
    who = {f["ip"] for f in a.findings if f["ip"] and SEV_RANK[f["severity"]] <= 2}
    who |= {x["ip"] for f in a.findings if not f["ip"] and SEV_RANK[f["severity"]] <= 2 for x in f["samples"]}
    # A spreadsheet runs a cell that starts with one of these as a formula, and visitors choose these values.
    safe = lambda v: "'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r") else v
    with open(path, "w", encoding="utf-8", newline="") as f:
        out = csv.writer(f)
        out.writerow(CSV_COLUMNS)
        for i in sorted(i for ip in who for i in a.by_ip.get(ip, ())):
            e = a.ev[i]
            out.writerow([safe(visible(v) if isinstance(v, str) else v) for v in (
                iso(e.ts), "Web request", f"{e.ip} {e.method} {e.uri} {e.status}", e.ip, e.peer, e.host, e.method, e.uri, e.status, e.size,
                e.ms if e.ms >= 0 else "", e.ua, e.ref, e.user, "yes" if a.sus[i] else "", " ".join(a.listed.get(i, ())), a.where(i))])


ITEM_NAMES = {"sites": "site", "pages": "page", "related": "address", "evidence_files": "file", "findings": "finding", "owasp_top_10": "category", "owasp": "code", "cve": "id", "mitre": "technique",
              "techniques": "technique", "custom": "rule", "lists": "list", "disabled": "rule", "attackers": "attacker", "steps": "step", "tactics": "tactic", "fuzzing_sessions": "session",
              "brute_force": "attack", "attack_groups": "group", "attack_events": "event",
              "ip_addresses": "address", "user_agents": "user_agent", "buckets": "bucket",
              "log_gaps": "gap", "warnings": "warning", "samples": "request",
              "different_answers": "request", "follow_up_samples": "request",
              "largest_responses": "request"}


def write_xml(rep, path):
    with open(path, "w", encoding="utf-8") as f:
        f.write('<?xml version="1.0" encoding="UTF-8"?>\n')

        def put(name, v, depth):
            pad = "  " * depth
            if isinstance(v, (dict, list)):
                if not v:
                    f.write(f"{pad}<{name}/>\n")
                    return
                f.write(f"{pad}<{name}>\n")
                kids = v.items() if isinstance(v, dict) else ((ITEM_NAMES.get(name, "item"), x) for x in v)
                for k, x in kids:
                    put(k, x, depth + 1)
                f.write(f"{pad}</{name}>\n")
            else:
                text = str(v).lower() if isinstance(v, bool) else "" if v is None else visible(v)
                f.write(f"{pad}<{name}>{xml_escape(text)}</{name}>\n")
        put("axtopsy", rep, 0)


CSS = """
:root{color-scheme:light;--bg:#f1f4f4;--card:#fff;--ink:#14211f;--dim:#56656a;--line:#d8dfe0;--wash:#edf2f2;--rail:#12292f;
--s1:#1680b0;--s2:#ea6a2a;--link:#0b6480;--critical:#c42b30;--high:#ea7a45;--medium:#e3a512;--low:#8a979c;
--hbg:#fce5da;--hink:#86320d;--mbg:#fcefc9;--mink:#664a00;--lbg:#e6ebec;--link2:#435157}
@media screen and (prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#0e1516;--card:#162021;--ink:#e8eeee;--dim:#9babaf;
--line:#2b393b;--wash:#1f2c2e;--rail:#0a1a1e;--s1:#2492c4;--s2:#e76624;--link:#7cc3dc;--critical:#d2383d;
--hbg:#4b2918;--hink:#ffb996;--mbg:#41340f;--mink:#ffd869;--lbg:#2a3739;--link2:#bcc9cc}}
*{box-sizing:border-box}html{scroll-padding-top:80px}[hidden]{display:none!important}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 "Segoe UI Variable Text","Segoe UI",system-ui,sans-serif}
a{color:var(--link)}p{margin:4px 0 12px;max-width:80ch}.dim{color:var(--dim)}
h1{font-size:20px;margin:0;line-height:1.3;font-weight:600;overflow-wrap:anywhere}h2{font-size:17px;margin:0 0 2px;font-weight:600}

/* Frame: side menu, case bar, content */
.app{display:grid;grid-template-columns:224px minmax(0,1fr);min-height:100vh}
.rail{background:var(--rail);color:#dfe9ea;position:sticky;top:0;height:100vh;display:flex;flex-direction:column;padding:20px 12px;overflow-y:auto}
.brand{display:flex;align-items:center;gap:10px;font-size:18px;font-weight:600;color:#fff;padding:0 10px 22px}
.brand svg{width:34px;height:28px;flex:none}.lines{fill:#5fb0c9}
.case{margin:0 0 18px;padding:14px 10px;border-block:1px solid #2b464e}.case dt{font-size:12.5px;color:#a3b8bc}
.case dd{margin:0 0 10px;color:#fff;overflow-wrap:anywhere}.case dd:last-child{margin:0}.case h1{font-size:16px}
.links{display:flex;flex-direction:column;gap:2px}
.links a{display:flex;justify-content:space-between;gap:8px;color:#c3d3d6;text-decoration:none;padding:8px 10px;border-radius:4px;white-space:nowrap}
.links a:hover{background:#1c3a42;color:#fff}.links a[aria-current]{background:#23464f;color:#fff;font-weight:600;box-shadow:inset 3px 0 var(--s2)}
.links i{font-style:normal;font-weight:400;font-variant-numeric:tabular-nums;color:#a9bfc3}.links i:empty{display:none}
.rail footer{margin-top:auto;padding:20px 10px 0;font-size:12.5px;color:#a3b8bc}.rail footer a{color:#cfe0e3;overflow-wrap:anywhere}
.rail button{font:inherit;width:100%;margin:0 0 14px;padding:7px 10px;color:#fff;background:none;border:1px solid #47656d;border-radius:4px;cursor:pointer}
.rail button:hover{background:#1c3a42}
.bar{position:sticky;top:0;z-index:5;background:var(--card);border-bottom:1px solid var(--line);padding:12px 28px;
display:flex;flex-wrap:wrap;gap:10px 24px;align-items:center;justify-content:space-between}
main{max-width:1800px;padding:20px 28px 40px}.js .tab:not(.on){display:none}
.scope{display:flex;flex-wrap:wrap;gap:4px 16px;align-items:center}
.bar input{font:inherit;color:var(--ink);background:var(--card);border:1px solid var(--line);border-radius:4px}
.scope input{font-variant-numeric:tabular-nums;padding:7px 10px;width:13.5em;max-width:100%}
.bar input:hover{border-color:var(--dim)}.scope input[aria-invalid=true]{border-color:var(--critical)}
.scope button{font:inherit;color:var(--link);background:none;border:0;padding:2px 0;cursor:pointer;text-decoration:underline}
html:not(.js) .scope input{pointer-events:none}#q{flex:0 1 300px;min-width:200px;padding:8px 12px}
#range{margin:0 0 16px;padding:10px 14px;max-width:none;background:var(--card);border:1px solid var(--line);border-left:3px solid var(--s1)}

/* Panels */
section{background:var(--card);border:1px solid var(--line);border-radius:4px;padding:18px 20px;margin:0 0 16px}
.start{border-top:3px solid var(--critical)}.calm{border-top:3px solid #2c9a55}
.verdict{display:grid;grid-template-columns:minmax(0,1fr) 250px;gap:20px 40px}
.lead{font-size:20px;line-height:1.35;font-weight:600;max-width:60ch;margin:4px 0 6px}
.todo{list-style:none;margin:14px 0 0;padding:0}.todo li{padding:10px 0;border-top:1px solid var(--line);overflow-wrap:anywhere}
.mix h3{font-size:14px;margin:0 0 8px}.mix .stack{display:flex;gap:2px;height:10px;margin:0 0 10px}.mix .stack i{min-width:4px}
.mix dl{margin:0}.mix dl div{display:flex;justify-content:space-between;align-items:center;padding:5px 0;border-bottom:1px solid var(--line)}
.mix .none{opacity:.5}.mix dd{margin:0;font-weight:600;font-variant-numeric:tabular-nums}
.tiles{display:grid;grid-template-columns:repeat(6,1fr);padding:0}.tiles div{padding:14px 20px;border-left:1px solid var(--line)}
.tiles div:first-child{border-left:0}.tiles b{display:block;font-size:24px;line-height:1.25;font-weight:600}
.notes h3{font-size:14px;margin:0}.notes ul{margin:4px 0 0;padding-left:20px}
.people{display:grid;grid-template-columns:repeat(auto-fill,minmax(430px,1fr));gap:0 36px}
.steps{list-style:none;margin:8px 0 0;padding:0}.steps li{display:grid;grid-template-columns:auto 1fr;gap:16px;padding:3px 0}
.steps time{color:var(--dim);white-space:nowrap;font-variant-numeric:tabular-nums}.steps a{color:var(--ink)}
.scard{border-top:1px solid var(--line);padding:14px 0}.scard h3{font-size:15px;margin:0 0 6px}.after{margin:8px 0 0}.after code{min-width:0}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px 20px;margin:0 0 10px}
.facts dt{color:var(--dim);font-size:12.5px}.facts dd{margin:0;overflow-wrap:anywhere}

/* Labels */
.sev{display:inline-block;min-width:68px;text-align:center;font-size:12.5px;line-height:20px;font-weight:600;padding:0 8px;border-radius:3px;white-space:nowrap}
.sev.critical{background:var(--critical);color:#fff}.sev.high{background:var(--hbg);color:var(--hink)}
.sev.medium{background:var(--mbg);color:var(--mink)}.sev.low{background:var(--lbg);color:var(--link2)}
.stack .critical{background:var(--critical)}.stack .high{background:var(--high)}.stack .medium{background:var(--medium)}.stack .low{background:var(--low)}
.flag{font-weight:600;font-size:12.5px;line-height:18px;display:inline-block;color:var(--ink);border:1px solid var(--critical);border-radius:3px;padding:0 6px;white-space:nowrap}
.tag{font:12.5px/20px inherit;font-family:inherit;background:var(--wash);border:0;border-radius:3px;color:var(--ink);padding:0 7px;margin:1px 3px 1px 0;cursor:pointer}
.tag:hover{background:var(--line)}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 14px}
.chips button{font:inherit;background:none;border:1px solid var(--line);border-radius:4px;color:var(--ink);padding:5px 12px;cursor:pointer}
.chips button[aria-pressed=true]{border-color:var(--ink);box-shadow:inset 0 0 0 1px var(--ink)}

/* Findings */
.f>summary,.fhead{display:grid;gap:4px 16px;padding:10px 12px;align-items:center;grid-template-columns:76px minmax(200px,1fr) 140px 170px 142px 72px}
.fhead{font-weight:600;color:var(--dim);background:var(--wash);border-block:1px solid var(--line);padding-block:7px}
.f{border-bottom:1px solid var(--line)}.f>summary{color:var(--ink);list-style:none}.f>summary::-webkit-details-marker{display:none}
.f>summary:hover,.f[open]>summary{background:var(--wash)}.f .name{font-weight:600}
.f .name:before{content:"";display:inline-block;width:6px;height:6px;margin:0 11px 2px 0;border:solid var(--dim);border-width:0 2px 2px 0;transform:rotate(-45deg)}
.f[open] .name:before{transform:rotate(45deg)}
.f .body{padding:16px 12px 20px 104px}.f h4{font-size:13px;margin:0 0 2px}.f .body p{margin:0 0 12px;overflow-wrap:anywhere}
.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:4px 32px}

/* Tables */
.wrap{overflow:auto;max-height:640px;border:1px solid var(--line);border-radius:3px}
table{border-collapse:collapse;width:100%}
th{position:sticky;top:0;background:var(--wash);color:var(--dim);text-align:left;font-weight:600;white-space:nowrap;cursor:pointer;box-shadow:0 1px var(--line);z-index:1}
th[aria-sort]{color:var(--ink)}th[aria-sort=ascending]:after{content:" \\2191"}th[aria-sort=descending]:after{content:" \\2193"}
th,td{padding:8px 12px;vertical-align:top}td{border-bottom:1px solid var(--line)}tbody tr:last-child>td{border-bottom:0}
table.main>tbody>tr:hover{background:var(--wash)}th.n{text-align:right}
.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}.t{white-space:nowrap;font-variant-numeric:tabular-nums}
code,.ip{font:12.5px/1.5 ui-monospace,Consolas,monospace;overflow-wrap:anywhere}code{display:inline-block;min-width:12ch}
.ip{background:none;border:0;padding:0;color:var(--link);cursor:pointer;white-space:nowrap}.ip:hover{text-decoration:underline}
.rep{min-width:110px}.rep summary{list-style-position:outside;margin-left:14px}.rep details{font-size:12.5px}.rep details[open]{width:240px}.wide{min-width:300px}.cat{min-width:150px}#owasp .wrap{max-height:none}
section h3{font-size:15px;margin:20px 0 8px}.scard h3,.mix h3{margin-top:0}
details>summary{cursor:pointer;color:var(--link)}details .wrap{margin:6px 0 10px}details th{position:static;cursor:default}

/* Charts */
.legend{display:flex;flex-wrap:wrap;gap:4px 18px;margin:8px 0}.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px}
.plot{overflow-x:auto}.plot svg{display:block;width:100%;height:auto;min-width:820px}.plot text{fill:var(--dim);font-size:12px}.plot .lane{fill:var(--ink)}
.hit{fill:transparent}.hit:hover{fill:var(--ink);fill-opacity:.07}.hit.off{fill:var(--card);fill-opacity:.8}
.mark{stroke:var(--card);stroke-width:1.5}.mark.critical{fill:var(--critical)}.mark.high{fill:var(--high)}.mark.medium{fill:var(--medium)}.mark.low{fill:var(--low)}
a:hover>.mark{stroke:var(--ink)}.mark.off{opacity:.12}
#tip{position:fixed;display:none;pointer-events:none;background:var(--ink);color:var(--card);padding:6px 10px;border-radius:4px;font-size:12.5px;white-space:pre;z-index:9}
:focus-visible{outline:2px solid var(--s1);outline-offset:2px}.links :focus-visible{outline-color:#fff}
@media screen and (max-width:1100px){.tiles{grid-template-columns:repeat(3,1fr)}.tiles div:nth-child(4){border-left:0}.f>summary,.fhead{grid-template-columns:76px minmax(180px,1fr) 130px 142px}
.f>summary>:nth-child(4),.f>summary>:nth-child(6),.fhead>:nth-child(4),.fhead>:nth-child(6){display:none}}
@media screen and (max-width:820px){.app{display:block}.rail{position:static;height:auto;padding:12px}.brand{padding-bottom:10px}.case{display:grid;grid-template-columns:auto 1fr;gap:2px 14px;padding:10px;margin-bottom:10px}.case dd{margin:0}.case h1{font-size:inherit}.links{flex-direction:row;overflow-x:auto}
.links a[aria-current]{box-shadow:inset 0 -3px var(--s2)}.rail footer{display:none}.bar{position:static;padding:12px 16px}main{padding:16px 12px}
html{scroll-padding-top:12px}#q{flex:1 1 100%}.verdict{grid-template-columns:1fr}.people{grid-template-columns:1fr}.fhead{display:none}
.f>summary{grid-template-columns:76px 1fr}.f>summary>:nth-child(n+3){grid-column:2}.f .body{padding-left:12px}}
@media screen and (max-width:480px){.tiles{grid-template-columns:repeat(2,1fr)}.tiles div:nth-child(n){border-left:0}.steps li{grid-template-columns:1fr;gap:0}}

/* Paper and PDF: a separate document, written for people who were not at the screen. */
.paper{display:none}
@page{size:A4;margin:18mm 16mm 16mm;@bottom-right{content:counter(page) " / " counter(pages);font:8pt "Segoe UI",sans-serif;color:#56656a}
@bottom-left{content:"CASENAME";font:8pt "Segoe UI",sans-serif;color:#56656a}}
@page:first{@bottom-right{content:""}@bottom-left{content:""}}
@media print{body{background:none;font-size:10pt;line-height:1.45;-webkit-print-color-adjust:exact;print-color-adjust:exact}.app,#tip{display:none!important}
.paper{display:block}.paper p{max-width:none;margin:0 0 3mm}.paper a{color:inherit;text-decoration:none}
.cover{break-after:page}.cover .lines{fill:#1680b0}.cover .brand{gap:4mm;color:var(--ink);padding:0 0 48mm;font-size:18pt}.cover .brand svg{width:15mm;height:12.3mm}
.cover h1{font-size:30pt;line-height:1.15;margin:0 0 3mm}.cover .sub{font-size:14pt;color:var(--dim);margin:0 0 14mm}
.paper .keys{display:grid;grid-template-columns:38mm 1fr;margin:0 0 6mm;border-top:1px solid var(--line)}
.paper .keys dt,.paper .keys dd{margin:0;padding:2.2mm 0;border-bottom:1px solid var(--line);overflow-wrap:anywhere}.paper .keys dt{color:var(--dim)}
.cover ol{margin:0;padding-left:5mm}.cover ol li{padding:.6mm 0}
.paper .part{break-before:page}.paper .first,.paper .flow{break-before:auto}.paper .flow{margin-top:10mm}.paper ul{margin:0 0 3mm;padding-left:5mm}.paper li{padding:.4mm 0}.paper h2{font-size:17pt;line-height:1.2;margin:0 0 4mm}.paper h3{font-size:12pt;margin:7mm 0 2mm}
.paper h4{font-size:10pt;margin:0 0 .5mm}.status{border-left:2mm solid var(--low);background:var(--wash);padding:4mm 5mm;margin:0 0 5mm}
.status.critical{border-color:var(--critical)}.status.high{border-color:var(--high)}.status.medium{border-color:var(--medium)}.status b{display:block;font-size:14pt;line-height:1.3;margin:0 0 1mm}
.status p:last-child{margin:0}.paper .tiles{border:1px solid var(--line);grid-template-columns:repeat(4,1fr);margin:0 0 5mm}.paper .tiles div{padding:3mm}.paper .tiles b{font-size:15pt}
.paper .wrap{max-height:none;overflow:visible;border:0;margin:0 0 4mm}.paper table{border-bottom:1px solid var(--line)}.paper h2+p{break-after:avoid}.paper th{position:static;white-space:normal}.paper th,.paper td{padding:1.6mm 2mm}.paper table{font-size:9pt}
.paper td,.paper code{overflow-wrap:anywhere}.paper code,.paper .ip{font-size:8.5pt;min-width:0;color:inherit}.paper .wide{min-width:0}.paper .blank{width:24mm}.paper .sev{font-size:8.5pt;line-height:5mm;min-width:15mm;padding:0 1.5mm}
.paper .when span,.paper .whole{white-space:nowrap}.paper .when{width:21mm}.paper .src{min-width:24mm;overflow-wrap:normal}
.paper .item{border-top:1px solid var(--line);padding:4mm 0 1mm}.paper .item>h3{margin:0 0 2.5mm;display:flex;gap:3mm;align-items:center}.paper .pair{display:grid;grid-template-columns:1fr 1fr;gap:0 8mm}
.paper .plot svg{min-width:0}.paper .plot text{font-size:16px}.paper .plot,.paper .legend,.status,.paper .tiles{break-inside:avoid}.paper h2,.paper h3,.paper h4,.paper .legend{break-after:avoid}.paper tr,.paper .pair>div{break-inside:avoid}}
"""

# Log lines that form an A; the suspicious one is its crossbar. FAVICON is a simpler cut for 16 pixels.
LOGO = ('<svg viewBox="0 0 614 504" aria-hidden="true"><path class="lines" d="M270 0h74a36 36 0 0 1 0 72h-74a36 36 0 0 1 0-72z'
        'M211 108h192a36 36 0 0 1 0 72H211a36 36 0 0 1 0-72zM94 324h133a36 36 0 0 1 0 72H94a36 36 0 0 1 0-72z'
        'M387 324h133a36 36 0 0 1 0 72H387a36 36 0 0 1 0-72zM36 432h133a36 36 0 0 1 0 72H36a36 36 0 0 1 0-72z'
        'M445 432h133a36 36 0 0 1 0 72H445a36 36 0 0 1 0-72z"/><rect x="117" y="216" width="380" height="72" rx="36" fill="#ea6a2a"/></svg>')
FAVICON = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><g fill="#2492c4"><rect x="5" y="1" width="6" height="3" rx="1.5"/>'
           '<rect x="0" y="11" width="6" height="3" rx="1.5"/><rect x="10" y="11" width="6" height="3" rx="1.5"/></g>'
           '<rect x="2" y="6" width="12" height="3" rx="1.5" fill="#ea6a2a"/></svg>')
JS = """
const q=document.getElementById('q'),tip=document.getElementById('tip');
const ROWS='table.main>tbody>tr,.scard,.f',tabs=[...document.querySelectorAll('.tab')],
 links=[...document.querySelectorAll('.links a')];let level='';
const from=document.getElementById('from'),to=document.getElementById('to'),reset=document.getElementById('reset'),
 note=document.getElementById('range'),STAMP=/^\\d{4}-\\d\\d-\\d\\d \\d\\d:\\d\\d:\\d\\d$/,spans=new WeakMap();
// A time typed as 2026-12-24, 2026-12-24 16:00 or 2026-12-24 16:00:05, filled up to the second. Null if wrong.
function stamp(box,rest){const t=box.value.trim().replace('T',' ').replace(/ *Z$/,'')||box.defaultValue,
 full=t+rest.slice(t.length),ok=/^\\d{4}-\\d\\d-\\d\\d( \\d\\d:\\d\\d(:\\d\\d)?)?$/.test(t),d=ok&&new Date(full.replace(' ','T')+'Z'),
 good=ok&&!isNaN(d)&&d.toISOString().slice(0,19).replace('T',' ')===full;
 box.setAttribute('aria-invalid',!good);return good?full:null}
// First and last time of a row, or null if it shows none.
function span(r){if(!spans.has(r)){const t=r.dataset.a?[r.dataset.a,r.dataset.b]:
  [...(r.cells||[])].filter(c=>c.classList.contains('t')).map(c=>c.textContent).filter(x=>STAMP.test(x));
  spans.set(r,t.length?[t[0],t[t.length-1]]:null)}return spans.get(r)}
function filter(){const v=q.value.trim().toLowerCase(),sum=new Map(),a=stamp(from,'0000-00-00 00:00:00'),b=stamp(to,'0000-00-00 23:59:59'),
  wrong=!a||!b||a>b,timed=!wrong&&(a>from.defaultValue||b<to.defaultValue),
  within=r=>{if(!timed)return true;const t=span(r);return !t||t[0]<=b&&t[1]>=a};
 if(a&&b&&a>b)to.setAttribute('aria-invalid',true);
 reset.hidden=from.value===from.defaultValue&&to.value===to.defaultValue;note.hidden=!wrong&&!timed;
 note.textContent=wrong?(a&&b?'The first time is after the second one.':'Write the time like 2026-12-24 16:00:00.')+' The whole log is shown.':
  'Showing what was active in this period. Counts, and lists without times, still cover the whole log. For a full recount, run Axtopsy again with --from '+a.replace(' ','T')+' --to '+b.replace(' ','T');
 document.querySelectorAll('.hit,.mark').forEach(x=>x.classList.toggle('off',!within(x)));
 document.querySelectorAll('.tab:not(#overview) table.sub>tbody>tr').forEach(r=>r.hidden=!within(r));
 document.querySelectorAll(ROWS).forEach(r=>{const hit=(!v||r.textContent.toLowerCase().includes(v))&&within(r);
  r.hidden=!hit||(r.matches('.f')&&level&&r.dataset.sev!==level);
  if(hit)sum.set(r.closest('.tab').id,(sum.get(r.closest('.tab').id)||0)+1)});
 links.forEach(a=>a.querySelector('i').textContent=v||timed?(sum.get(a.hash.slice(1))||0):'');
 document.querySelectorAll('[data-count]').forEach(c=>{const all=[...c.closest('section').querySelectorAll(ROWS)];
  c.textContent=(v||timed||level&&c.closest('#list'))&&all.length?'Showing '+all.filter(r=>!r.hidden).length+' of '+all.length+'.':''})}
function go(){const t=document.getElementById(location.hash.slice(1))||tabs[0],tab=t.closest('.tab')||tabs[0];
 tabs.forEach(x=>x.classList.toggle('on',x===tab));
 links.forEach(a=>a.hash==='#'+tab.id?a.setAttribute('aria-current','page'):a.removeAttribute('aria-current'));
 if(t.matches('.f')){t.hidden=false;t.open=true}
 if(t===tab)scrollTo(0,0);else t.scrollIntoView()}
document.documentElement.classList.add('js');addEventListener('hashchange',go);go();
let wait;[q,from,to].forEach(x=>x.addEventListener('input',()=>{clearTimeout(wait);wait=setTimeout(filter,x===q?150:500)}));
[from,to].forEach(x=>x.addEventListener('change',filter));
reset.addEventListener('click',()=>{from.value=from.defaultValue;to.value=to.defaultValue;filter()});
document.addEventListener('click',e=>{
 const tag=e.target.closest('.tag'),chip=e.target.closest('.chips button'),ip=e.target.closest('.ip');
 if(tag){e.preventDefault();q.value=tag.textContent;filter();location.hash='findings';return}
 if(chip){level=chip.dataset.level;chip.parentNode.querySelectorAll('button').forEach(b=>b.setAttribute('aria-pressed',b===chip));filter();return}
 if(ip){e.preventDefault();q.value=q.value===ip.textContent?'':ip.textContent;filter();return}
 const th=e.target.closest('table.main>thead th');if(!th)return;
 const tb=th.closest('table').tBodies[0],i=th.cellIndex,desc=th.getAttribute('aria-sort')!=='descending';
 th.parentNode.querySelectorAll('th').forEach(x=>x.removeAttribute('aria-sort'));
 th.setAttribute('aria-sort',desc?'descending':'ascending');
 const key=r=>{const c=r.cells[i];return c.dataset.v!==undefined?+c.dataset.v:c.textContent};
 [...tb.rows].map(r=>[key(r),r]).sort((a,b)=>(typeof a[0]==='number'?a[0]-b[0]:a[0].localeCompare(b[0]))*(desc?-1:1))
  .forEach(x=>tb.append(x[1]))});
// The browser suggests the page title as the PDF's name, so use the name of the report file.
const shownTitle=document.title;addEventListener('beforeprint',()=>{const n=decodeURIComponent(location.pathname.split('/').pop()).replace(/\\.html?$/i,'');if(n)document.title=n});
addEventListener('afterprint',()=>document.title=shownTitle);
document.getElementById('print').addEventListener('click',()=>print());
document.addEventListener('mousemove',e=>{const h=e.target.closest('.hit,.mark');
 if(!h){tip.style.display='none';return}
 tip.textContent=h.dataset.tip;tip.style.display='block';
 tip.style.left=Math.min(e.clientX+14,innerWidth-tip.offsetWidth-8)+'px';tip.style.top=(e.clientY+14)+'px'});
"""


def h(v):
    return html.escape(visible(v), quote=True)


def num(v):
    return f'<td class="n" data-v="{v}">{v:,}</td>'


def ipb(ip):
    if not ip:
        return '<span class="dim">Several / none</span>'
    return f'<button class="ip" title="Filter the report by this address">{h(ip)}</button>'


def cut(s, n=400):
    s = str(s)
    return s if len(s) <= n else s[:n] + f"... ({len(s):,} characters; the JSON report has all of it)"


def pairs(items, key="value", n=6):
    more = f", +{len(items) - n} more" if len(items) > n else ""
    return ", ".join(f"{h(x[key])} ({x['count']:,})" for x in items[:n]) + more


def when(s):
    return f'<td class="t">{s[:10]} {s[11:19]}</td>' if s else "<td></td>"


def lasted(first, last):
    """Attributes that let the time boxes of the report filter an element."""
    return f' data-a="{first[:19].replace("T", " ")}" data-b="{last[:19].replace("T", " ")}"'


def table(heads, rows, cls="main"):
    if not rows:
        return '<p class="dim">Nothing found.</p>'
    th = "".join(f'<th scope="col"{" class=n" if x.startswith("#") else ""}>{h(x.lstrip("#"))}</th>' for x in heads)
    return (f'<div class="wrap"><table class="{cls}"><thead><tr>{th}</tr></thead><tbody>'
            + "".join(f"<tr>{r}</tr>" for r in rows) + "</tbody></table></div>")


def requests_table(rows):
    return table(["Time (UTC)", "Request", "Status", "Size", "Evidence"],
                 [when(r["time"]) + f'<td class="wide"><code>{h(r["method"])} {h(cut(r["uri"]))}</code>'
                  + (f'<br><span class="dim">decoded</span> <code>{h(cut(r["uri_decoded"]))}</code>'
                     if "uri_decoded" in r else "")
                  + f'</td><td>{r["status"]}</td><td class="t">{human_bytes(r["size"])}</td>'
                    f'<td class="t dim">{h(r["evidence"])}</td>' for r in rows], "sub")


def nice_max(v):
    m = 10 ** (len(str(v)) - 1)
    return next(int(k * m) for k in (1, 2, 4, 5, 10) if k * m >= v and k * m >= 1)


def chart(rep, shown):
    b = rep["timeline"]["buckets"]
    if not b:
        return ""
    W, H, L, B, T = 1240, 230, 172, 28, 12
    top = max(4, nice_max(max(x["requests"] for x in b)))
    slot = (W - L) / len(b)
    bw = max(1.5, min(24, slot - 2))
    y = lambda v: T + (H - T - B) * (1 - v / top)
    out = [f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="Requests over time, suspicious and other">']
    for k in range(5):
        v = top * k / 4
        out.append(f'<line x1="{L}" x2="{W}" y1="{y(v):.1f}" y2="{y(v):.1f}" stroke="var(--line)"/>'
                   f'<text x="{L - 8}" y="{y(v) + 4:.1f}" text-anchor="end">{v:,.0f}</text>')

    def bar(x, y0, y1, color, rounded):
        if y1 - y0 < 0.5:
            y0 = y1 - 0.5
        r = min(4, bw / 2, y1 - y0) if rounded else 0
        return (f'<path fill="var({color})" d="M{x:.1f},{y1:.1f}V{y0 + r:.1f}q0,{-r:.1f} {r:.1f},{-r:.1f}'
                f'h{bw - 2 * r:.1f}q{r:.1f},0 {r:.1f},{r:.1f}V{y1:.1f}z"/>')
    step = max(1, -(-len(b) // 8))
    secs = rep["timeline"]["bucket_seconds"]
    for i, x in enumerate(b):
        px = L + i * slot + (slot - bw) / 2
        s, o = x["suspicious"], x["requests"] - x["suspicious"]
        base = H - B
        if s:
            out.append(bar(px, y(s), base, "--s2", not o))
        if o:
            y1 = y(s) - (2 if s else 0)
            out.append(bar(px, min(y(s + o), y1), y1, "--s1", True))
        t = x["start"]
        if i % step == 0:
            label = t[:10] if secs >= 86400 else t[5:10] + " " + t[11:16] if secs >= 60 else t[11:19]
            out.append(f'<text x="{L + i * slot:.1f}" y="{H - 8}">{label}</text>')
        tip = f"{t[:10]} {t[11:19]} UTC\n{x['requests']:,} requests\n{s:,} suspicious"
        out.append(f'<rect class="hit" x="{L + i * slot:.1f}" y="{T}" width="{slot:.1f}" height="{H - T - B}"'
                   f'{lasted(t, iso(datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp() + secs - 1))} '
                   f'data-tip="{h(tip)}"/>')
    out.append("</svg>")
    stages = attack_stages(rep, shown, W, L, W - L)
    rows = [when(x["start"]) + num(x["requests"]) + num(x["suspicious"]) for x in b if x["requests"]]
    return ('<div class="legend"><span><i style="background:var(--s2)"></i>Suspicious</span>'
            '<span><i style="background:var(--s1)"></i>Other requests</span></div>'
            '<div class="plot">' + "".join(out) + "</div>" + stages +
            "<details><summary>Show as a table</summary>"
            + table(["From (UTC)", "#Requests", "#Suspicious"], rows, "sub") + "</details>")


def attack_stages(rep, shown, W, L, span):
    """One lane per ATT&CK tactic on the time axis of the chart above it, one mark per finding."""
    order = list(dict.fromkeys(m["tactic"] for m in rep["mitre_attack"]["techniques"]))
    lanes = {t: [] for t in order}
    for f in rep["findings"]:
        if f["id"] in shown and f["mitre"]:
            lanes[f["mitre"][0]["tactic"]].append(f)
    lanes = {t: x for t, x in lanes.items() if x}
    if not lanes:
        return ""
    secs = lambda t: datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp()
    b, step, row = rep["timeline"]["buckets"], rep["timeline"]["bucket_seconds"], 26
    first, total = secs(b[0]["start"]), len(b) * step
    at = lambda t: L + max(0, min(1, (secs(t) - first) / total)) * span
    out = [f'<svg viewBox="0 0 {W} {len(lanes) * row + 2}" role="img" aria-label="Findings over time, by ATT&amp;CK tactic">']
    for i, (tactic, found) in enumerate(lanes.items()):
        y = i * row
        out.append(f'<line x1="0" x2="{W}" y1="{y + row}" y2="{y + row}" stroke="var(--line)"/>'
                   f'<text class="lane" x="0" y="{y + 18}">{h(tactic)}</text>')
        for f in sorted(found, key=lambda f: -SEV_RANK[f["severity"]]):
            x = min(at(f["start"]), W - 9)
            tip = f'{f["title"]}\n{f["severity"].title()}, {f["ip"] or "several addresses"}\n{f["start"][:19].replace("T", " ")} UTC'
            out.append(f'<a href="#f{f["id"]}" aria-label="{h(f["title"])}"><rect class="mark {f["severity"]}" x="{x:.1f}" y="{y + 7}" '
                       f'width="{max(9, at(f["end"]) - x):.1f}" height="12" rx="2"{lasted(f["start"], f["end"])} data-tip="{h(tip)}"/></a>')
    key = "".join(f'<span><i style="background:var(--{x})"></i>{x.title()}</span>' for x in SEVERITIES[:4])
    return (f'<h3>Attack stages</h3><p class="dim">When each finding was active, by ATT&amp;CK tactic, on the same time axis. '
            f'Select a mark to open the finding.</p><div class="legend">{key}</div><div class="plot">{"".join(out)}</svg></div>')


# What a finding could mean for the organisation if it is confirmed, by CWE number.
IMPACT = {}
for _cwes, _text in (
        ("22 41 55 98 73 200 538 532 552 425 548", "Files on the server, such as settings, source code or passwords, may have been read."),
        ("321 522 312 256", "Private keys or passwords may have been taken, and could be used to sign in or to read protected traffic."),
        ("89 90 943 91 643", "Information in the database may have been read or changed."),
        ("78 88 94 95 917 434 502 506 122 787 1336 1395", "Someone may have run their own programs on the server, which can mean full control of it."),
        ("307 521 1391 287 384 294", "Someone may have signed in to an account that is not theirs."),
        ("284 285 288 639 863 706 20 116", "Someone may have opened pages or records that they should not see."),
        ("918 441", "The server may have been used to reach other systems."),
        ("79 113 93 601", "Visitors may have been sent to a harmful page, or their sessions misused."),
        ("125 908 201", "Data from the server's memory may have leaked."),
        ("16 489 799", "An outsider may have learned how the site is built, or found pages that are not meant for the public.")):
    IMPACT.update(dict.fromkeys(_cwes.split(), _text))


def paper(rep, title, charts):
    """The document that is printed or saved as PDF: summary and actions first, evidence last."""
    s, r, ev = rep["summary"], rep["report"], rep["evidence_files"]
    clock = lambda t: h(t[:19].replace("T", " "))
    mark = lambda x: f'<span class="sev {x}">{x.title()}</span>'
    # Addresses and dates stay on one line, log lines may break after the file name.
    who_ = lambda ip: f'<td class="{"whole" if len(ip) < 16 else ""}">{h(ip)}</td>'
    at = lambda t: f'<td class="when"><span>{h(t[:10])}</span> <span>{h(t[11:19])}</span></td>'
    source = lambda e: f'<td class="src">{h(e).replace(":", ":<wbr>")}</td>'
    facts = lambda rows: '<dl class="keys">' + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in rows if v) + "</dl>"
    info = {x["ip"]: x for x in rep["ip_addresses"]}

    # One entry per kind of finding, however many addresses it came from.
    kinds = {}
    for f in rep["findings"]:
        kinds.setdefault(f["title"], []).append(f)
    kinds = sorted(kinds.values(), key=lambda k: (not any(f["sign_of_success"] for f in k), min(SEV_RANK[f["severity"]] for f in k)))
    top = lambda k: min(k, key=lambda f: SEV_RANK[f["severity"]])
    hit = lambda k: any(f["sign_of_success"] for f in k)
    worked = [k for k in kinds if hit(k)]
    serious = [k for k in kinds if not hit(k) and top(k)["severity"] in ("critical", "high")]
    medium = [k for k in kinds if not hit(k) and top(k)["severity"] == "medium"]
    minor = [k for k in kinds if not hit(k) and top(k)["severity"] == "low"]
    names = lambda ks, n=4: ", ".join(h(top(k)["title"]) for k in ks[:n]) + (f" and {len(ks) - n} more" if len(ks) > n else "")

    if worked:
        level, head = min((top(k)["severity"] for k in worked), key=SEV_RANK.get), "An attack may have succeeded"
        text = (f"The log shows {plural(len(worked), 'type')} of attack that may have worked: {names(worked)}. This is not yet confirmed. "
                "The server and application logs need to be checked first.")
    elif serious:
        level, head = min((top(k)["severity"] for k in serious), key=SEV_RANK.get), "Serious attack attempts, with no clear sign of success"
        text = f"The log shows {names(serious)}. Nothing in it suggests that these attempts worked, but an access log alone cannot rule that out."
    elif medium:
        level, head = "medium", "Suspicious activity, with no clear sign of success"
        text = f"The log shows {names(medium)}. Nothing in it suggests a successful attack."
    elif minor:
        level, head, text = "low", "Minor observations only", f"The log shows {names(minor)}. Nothing in it suggests an attack that worked."
    else:
        level, head, text = "low", "Nothing suspicious was found", "No attack was recognised in this log. An access log cannot show every kind of attack."

    people = rep["attackers"]
    story = [f'Between {clock(s["first_request"])} and {clock(s["last_request"])} UTC, the server recorded {plural(s["requests"], "request")} '
             f'from {plural(s["ip_addresses"], "address", "addresses")}. {plural(s["suspicious_requests"], "request was", "requests were")} suspicious, '
             f'{"from " + plural(len(people), "address", "addresses") if people else "and no address stood out"}.']
    for a in people[:3]:
        steps = list(dict.fromkeys(x["title"] for x in a["steps"]))
        known = info.get(a["ip"], {})
        about = [x for x in ("internal" if known.get("network") == "internal" else "", ) if x]
        rep_word = known.get("reputation", {}).get("verdict", "")
        about += [f"reputation: {rep_word.lower()}"] if rep_word in VERDICTS[:4] else []
        after = a["after_success"]
        story.append(f'<b>{h(a["ip"])}</b>{" (" + ", ".join(about) + ")" if about else ""} was active from {clock(a["first_seen"])} to {clock(a["last_seen"])}. '
                     f'What was seen, in order: {h(", ".join(steps[:5]))}{f" and {len(steps) - 5} more" if len(steps) > 5 else ""}.'
                     + (f' From the first sign of success on, the server answered {plural(after["requests"], "request")} from it and sent '
                        f'{human_bytes(after["bytes_sent"])}.' if after.get("requests") else ""))
    if len(people) > 3:
        story.append(f"{plural(len(people) - 3, 'more address', 'more addresses')} also sent suspicious requests. See section 5.")
    if any(info.get(a["ip"], {}).get("network") == "internal" for a in people):
        story.append("An internal address can be a device inside the organisation, or a proxy or load balancer that hides the real sender. Find out which it is.")
    risks = {}
    for k in worked:
        number = (next((f["cwe"] for f in k if f["cwe"]), "") or "").replace("CWE-", "")
        risks.setdefault(IMPACT.get(number, "Its effect is not known yet."), []).append(top(k)["title"])
    impact = ("<h3>Possible impact, if confirmed</h3><ul>" + "".join(f'<li>{text_} <span class="dim">({h(", ".join(t))})</span></li>' for text_, t in risks.items())
              + "</ul>") if risks else ""
    pages = list(dict.fromkeys(x["uri"].split("?")[0] for k in worked for f in k if f["sign_of_success"] for x in f["samples"] if 200 <= x["status"] < 400))
    affected = (f'<h3>Pages to check</h3><p>These answered a request that may have worked:</p><p>{"<br>".join(f"<code>{h(cut(p, 110))}</code>" for p in pages[:5])}'
                f'{f"<br>and {len(pages) - 5} more" if len(pages) > 5 else ""}</p>') if pages else ""

    todo, told = [("now", "Keep the original log files unchanged, and limit who can open them. Their hashes are in appendix B.", "Evidence")], set()
    for when_, ks in (("now", worked), ("next", serious), ("later", medium[:6])):
        for k in ks:
            f = top(k)
            if f["next_step"] not in told:
                told.add(f["next_step"])
                todo.append((when_, f["next_step"], f["title"]))
    label = {"now": "critical", "next": "medium", "later": "low"}
    actions = table(["Priority", "Action", "Because of", "Owner", "Due"], [
        f'<td><span class="sev {label[p]}">{p.title()}</span></td><td>{h(what)}</td><td>{h(why)}</td><td class="blank"></td><td class="blank"></td>'
        for p, what, why in todo], "sub") if kinds else "<p>No action is needed because of this log.</p>"

    big = sorted((f for f in rep["findings"] if f["sign_of_success"] or f["severity"] in ("critical", "high")), key=lambda f: f["start"])
    plenty = f"<p>The first 40 of {len(big):,} events. The HTML report has all of them.</p>" if len(big) > 40 else ""
    events = table(["Time (UTC)", "What happened", "From", "Severity", "Result"], [
        at(f["start"]) + f'<td><b>{h(f["title"])}</b><br>{h(f["meaning"])}</td>{who_(f["ip"] or "Several")}<td>{mark(f["severity"])}</td>'
        f'<td>{"May have worked" if f["sign_of_success"] else "No clear sign"}</td>' for f in big[:40]], "sub") if big else "<p>There were no serious events.</p>"

    def detail(k):
        f = top(k)
        mine = sorted(k, key=lambda x: (not x["sign_of_success"], SEV_RANK[x["severity"]], x["start"]))
        shots = [x for y in mine for x in y["samples"]][:4]
        codes = "; ".join([f'{m["id"]} {m["name"]} ({m["tactic"]})' for m in f["mitre"]])
        kinds_ = ", ".join(next(o["name"] for o in rep["owasp_top_10"] if o["code"].startswith(c)) + f" ({c})" for c in f["owasp"])
        refs = [x for x in (f"MITRE ATT&CK: {codes}" if codes else "", f"OWASP: {kinds_}" if kinds_ else "", ", ".join(filter(None, [f["cwe"], *f["cve"]]))) if x]
        return (f'<div class="item"><h3>{mark(f["severity"])}<span>{h(f["title"])}</span>{"<span class=flag>May have worked</span>" if hit(k) else ""}</h3>'
                f'<div class="pair"><div><h4>What it means</h4><p>{h(f["meaning"])}</p></div><div><h4>What to do</h4><p>{h(f["next_step"])}</p></div></div>'
                + table(["Address", "First (UTC)", "Last (UTC)", "#Requests", "What was seen"], [
                    who_(x["ip"] or "Several") + at(x["start"]) + at(x["end"]) + num(x["count"]) + f'<td>{h(cut(x["detail"], 260))}</td>' for x in mine[:8]], "sub")
                + (f"<p>and {len(mine) - 8:,} more addresses</p>" if len(mine) > 8 else "")
                + ("<h4>Example requests</h4>" + table(["Time (UTC)", "Request", "Status", "Log line"], [
                    at(x["time"]) + f'<td><code>{h(x["method"])} {h(cut(x.get("uri_decoded") or x["uri"], 170))}</code></td><td>{x["status"]}</td>{source(x["evidence"])}'
                    for x in shots], "sub") if shots else "")
                + (f'<p class="dim">{h(". ".join(refs))}</p>' if refs else "") + "</div>")
    full = worked + serious + medium
    small = table(["Observation", "What it means", "#Times"], [f'<td>{h(top(k)["title"])}</td><td>{h(top(k)["meaning"])}</td>' + num(len(k)) for k in minor], "sub") if minor else ""
    details = "".join(detail(k) for k in full[:40]) or "<p>There is nothing to describe.</p>"

    who = table(["Address", "Reputation", "Highest", "First (UTC)", "Last (UTC)", "#Requests", "Result"], [
        f'{who_(a["ip"])}<td>{info[a["ip"]]["reputation"]["verdict"] if a["ip"] in info else ""}</td><td>{mark(a["highest_severity"])}</td>'
        + at(a["first_seen"]) + at(a["last_seen"]) + num(a["requests"]) + f'<td>{"May have worked" if a["sign_of_success"] else "No clear sign"}</td>'
        for a in people[:40]], "sub") if people else "<p>No address stood out.</p>"
    more = f"<p>The first 40 of {len(people):,}. The HTML report has all of them.</p>" if len(people) > 40 else ""
    mitre = table(["Stage", "Technique", "Highest", "#Findings"], [
        f'<td>{h(m["tactic"])}</td><td>{m["id"]} {h(m["name"])}</td><td>{mark(m["highest_severity"])}</td>' + num(m["findings"]) for m in rep["mitre_attack"]["techniques"]], "sub")
    owasp = table(["Category", "Highest", "#Findings", "Not visible in access logs"], [
        f'<td>{h(c["code"][:3])} {h(c["name"])}</td><td>{mark(c["highest_severity"]) if c["highest_severity"] else "None"}</td>' + num(c["findings"])
        + f'<td>{h(c["not_visible_in_access_logs"])}</td>' for c in rep["owasp_top_10"]], "sub")
    files = table(["File", "#Lines", "#Not readable", "SHA-256"], [
        f'<td>{h(os.path.basename(f["path"]))}</td>' + num(f.get("lines", 0)) + num(f.get("unparsed", 0)) + f'<td><code>{f.get("sha256", "")}</code></td>' for f in ev], "sub")
    gaps = "".join(f'<li>{clock(g["start"])} to {clock(g["end"])} ({g["hours"]:,} hours, {h(g["scope"])})</li>' for g in rep["log_gaps"][:15])
    notes = "".join(f"<li>{h(w)}</li>" for w in r["warnings"])

    # Charts without what only works on a screen.
    charts = re.sub(r'<rect class="hit".*?/>|<details>.*?</details>|</?a\b[^>]*>| data-(?:tip|a|b)="[^"]*"| Select a mark to open the finding\.', "", charts, flags=re.S)
    names_ = ["Management summary", "Recommended actions", "Sequence of events", "Findings in detail", "Addresses involved",
              "Appendix A: MITRE ATT&amp;CK and OWASP", "Appendix B: Evidence and method"]
    part = lambda n, body, cls="part": f'<div class="{cls}"><h2>{f"{n + 1}. " if n < 5 else ""}{names_[n]}</h2>{body}</div>'
    tile = lambda v, k: f"<div><b>{v:,}</b><span class=dim>{k}</span></div>"
    return (f'<div class="paper"><div class="cover"><div class="brand">{LOGO}Axtopsy</div><h1>{title}</h1><p class="sub">Security report on web server access logs</p>'
            + facts([("Status", h(head)), ("Prepared by", h(r["examiner"])), ("Period covered", f'{clock(s["first_request"])} to {clock(s["last_request"])} UTC'),
                     ("Report created", f'{clock(r["generated"])} UTC')])
            + "<h4>Contents</h4><ol>" + "".join(f"<li>{x}</li>" for x in names_[:5]) + f"</ol><p>{names_[5]}<br>{names_[6]}</p></div>"
            + part(0, f'<div class="status {level}"><b>{head}</b><p>{text}</p></div><div class="tiles">{tile(len(worked), "type of attack that may have worked" if len(worked) == 1 else "types of attack that may have worked")}'
                      f'{tile(sum(f["severity"] in ("critical", "high") for f in rep["findings"]), "critical and high findings")}{tile(len(people), "suspicious addresses")}'
                      f'{tile(s["suspicious_requests"], "suspicious requests")}</div><h3>What happened</h3>' + "".join(f"<p>{x}</p>" for x in story) + impact + affected
                      + "<h3>What we do not know</h3><p>An access log shows which pages were requested and how the server answered. It does not show what was sent in forms, "
                        "what data left the server, or what an attacker did inside it. Those questions need the application, server and network logs.</p>", "part first")
            + part(1, "<p>Fill in the owner and date for each action. In this report, a 2xx answer means that the server accepted a request, "
                      "4xx that it refused it, and 5xx that it failed.</p>" + actions)
            + part(2, "<p>Critical and high findings, and any that may have worked, in the order they started.</p>" + events + plenty + charts, "part flow")
            + part(3, "<p>Findings that may have worked come first, then the most serious.</p>" + details
                   + (f"<p>{len(full) - 40:,} more types are in the HTML report.</p>" if len(full) > 40 else "") + (f"<h3>Minor observations</h3>{small}" if small else ""))
            + part(4, who + more, "part flow")
            + part(5, f"<h3>MITRE ATT&amp;CK techniques seen</h3>{mitre}<h3>OWASP Top 10:2025</h3><p>No findings does not mean that a category is safe.</p>{owasp}")
            + part(6, "<h3>Log files</h3><p>The hashes were taken before the analysis, to show that the files have not changed since.</p>" + files
                   + (f"<h3>Periods with no entries</h3><ul>{gaps}</ul>" if gaps else "") + (f"<h3>Notes</h3><ul>{notes}</ul>" if notes else "")
                   + f'<h3>Method</h3><p>{h(r["tool"])} compared every request with {r["rules"]["count"]:,} attack patterns and looked for behaviour such as fuzzing and password guessing. '
                     f'The result is a set of leads that a person needs to confirm. Severity drops by one level when the server did not accept the request. The HTML report from the same run has the full tables.</p>'
                     f'<p>Rules SHA-256: <code>{r["rules"]["sha256"]}</code></p>', "part flow") + "</div>")


def write_html(rep, path, limit):
    s, r = rep["summary"], rep["report"]
    parts = []          # (id, html), sorted into tabs at the end
    clock = lambda t: h(t[:19].replace("T", " "))
    mark = lambda x: f'<span class="sev {x}">{x.title()}</span>'
    flag = '<span class="flag">May have worked</span>'
    tag = lambda code: f'<button class="tag" title="Show findings with this code">{h(code)}</button>'
    site = lambda url, text: f'<a href="{url}" target="_blank" rel="noopener noreferrer">{h(text)}</a>'

    def capped(rows):
        note = (f'<p class="dim">Showing the first {limit:,} of {len(rows):,} rows. The JSON and XML reports '
                "hold all of them.</p>") if len(rows) > limit else ""
        return rows[:limit], note

    def section(ident, title, intro, body):
        parts.append((ident, f'<section id="{ident}"><h2>{title}</h2><p class="dim">{intro} '
                                    f'<span data-count></span></p>{body}</section>'))

    sev = lambda x: (f'<td data-v="{SEV_RANK.get(x, 9)}"><span class="sev {x}">{x.title()}</span></td>'
                     if x else '<td data-v="9" class="dim">None</td>')
    tags = lambda x: "".join(tag(c) for c in x["cve"]) + "".join(tag(c) for c in x["owasp"]) + "".join(tag(m["id"]) for m in x["mitre"])
    section("owasp", "OWASP Top 10:2025", "What the log shows for each category. No findings does not mean a "
            "category is safe: the last column lists what an access log cannot show. Select a code to "
            "see its findings.", table(
                ["Category", "Highest", "#Findings", "#Addresses", "Log coverage", "Found", "Looked for",
                 "Not visible in access logs"],
                [f'<td class="cat">{tag(c["code"][:3])}<br>{h(c["name"])}</td>' + sev(c["highest_severity"])
                 + num(c["findings"]) + num(c["ip_count"]) + f'<td>{c["log_coverage"]}</td><td>'
                 + (pairs(c["finding_types"], n=4) or '<span class="dim">Nothing</span>')
                 + f'</td><td class="dim">{h(c["looks_for"])}</td><td class="dim">{h(c["not_visible_in_access_logs"])}</td>'
                 for c in rep["owasp_top_10"]]))
    mt = rep["mitre_attack"]
    section("mitre", f'MITRE ATT&amp;CK techniques (v{mt["version"]})', "The attack stages seen in this log, in the order an "
            "attack usually follows. ATT&amp;CK describes attacker behaviour, so weaknesses such as a page that fails often "
            "have no technique.", table(
                ["Tactic", "Technique", "Name", "Highest", "#Findings", "#Addresses", "Found"],
                [f'<td class="t" data-v="{n}">{h(m["tactic"])}</td><td class="t">{tag(m["id"])}</td>'
                 f'<td>{site(m["url"], m["name"])}</td>' + sev(m["highest_severity"]) + num(m["findings"])
                 + num(m["ip_count"]) + f'<td>{pairs(m["finding_types"], n=4)}</td>' for n, m in enumerate(mt["techniques"])]))

    # Findings: one line each, with the explanation and the requests inside.
    def finding(f):
        codes = ("".join(f'<p>{tag(m["id"])} {site("https://attack.mitre.org/techniques/" + m["id"].replace(".", "/") + "/", m["name"])}'
                         f' <span class="dim">{h(m["tactic"])}</span></p>' for m in f["mitre"])
                 or '<p class="dim">No matching technique</p>')
        owasp = ("".join(f'<p>{tag(c)} {h(next(o["name"] for o in rep["owasp_top_10"] if o["code"].startswith(c)))}</p>'
                         for c in f["owasp"]) or '<p class="dim">Not an OWASP category</p>')
        return (f'<details class="f" id="f{f["id"]}" data-sev="{f["severity"]}"{lasted(f["start"], f["end"])}><summary>{mark(f["severity"])}'
                f'<span class="name">{h(f["title"])} {flag if f["sign_of_success"] else ""}</span><span>{ipb(f["ip"])}</span>'
                f'<span>{"".join(tag(m["id"]) for m in f["mitre"])}</span>'
                f'<span class="dim t">{clock(f["start"])}</span><span class="n">{f["count"]:,}</span></summary>'
                f'<div class="body"><div class="two"><div><h4>What it means</h4><p>{h(f["meaning"])}</p></div>'
                f'<div><h4>What to check next</h4><p>{h(f["next_step"])}</p></div>'
                f'<div><h4>What was seen</h4><p>{h(f["detail"])}</p></div>'
                f'<div><h4>When (UTC)</h4><p>{clock(f["start"])} to {clock(f["end"])}</p></div>'
                f'<div><h4>MITRE ATT&amp;CK</h4>{codes}</div><div><h4>OWASP Top 10:2025</h4>{owasp}'
                + (f'<p class="dim">{f["cwe"]}</p>' if f["cwe"] else "") + '</div>'
                + ('<div><h4>CVE</h4><p>' + "".join(tag(c) + " " + site("https://nvd.nist.gov/vuln/detail/" + c, "NVD record")
                                                     + "<br>" for c in f["cve"]) + '</p></div>' if f["cve"] else "") + '</div>'
                + (f'<h4>Example requests</h4>{requests_table(f["samples"])}' if f["samples"]
                   else f'<h4>Evidence</h4><p>{h(", ".join(f["evidence"]))}</p>') + '</div></details>')
    rows, note = capped(rep["findings"])
    counts = {x["value"]: x["count"] for x in s["findings_by_severity"]}
    chips = "".join(f'<button data-level="{v}" aria-pressed="{str(not v).lower()}">{label}</button>' for v, label in
                    [("", f'All ({len(rep["findings"]):,})')]
                    + [(x, f"{mark(x)} ({counts[x]:,})") for x in SEVERITIES[:4] if counts[x]])
    section("list", "Findings", "Most serious first. Open one to see what it means, what to check next and example requests.",
            f'<div class="chips" role="group" aria-label="Severity">{chips}</div>{note}'
            '<div class="fhead"><span>Severity</span><span>Finding</span><span>Address</span><span>ATT&amp;CK</span>'
            '<span>First seen (UTC)</span><span class="n">Requests</span></div>'
            + ("".join(finding(f) for f in rows) or '<p class="dim">Nothing found.</p>'))

    # Overview: the answer first, then who did what.
    shown = {f["id"] for f in rows}
    ref = lambda n, text: f'<a href="#f{n}">{h(text)}</a>' if n in shown else h(text)
    worked = [f for f in rep["findings"] if f["sign_of_success"]]
    urgent = counts["critical"] + counts["high"]
    people = rep["attackers"]
    if worked:
        lead = (f"{plural(len(worked), 'finding')} may show an attack that worked. Check "
                f"{'it' if len(worked) == 1 else 'these'} first.")
    elif urgent:
        lead = f"{plural(urgent, 'serious finding')}, but no clear sign that an attack worked. Check the critical and high ones."
    elif rep["findings"]:
        lead = "Only medium and low findings, and no clear sign that an attack worked."
    else:
        lead = "Nothing suspicious was found in this log."
    todo = "".join(f'<li>{mark(f["severity"])} &nbsp;<b>{ref(f["id"], f["title"])}</b> from {ipb(f["ip"]) if f["ip"] else "several addresses"} at {clock(f["start"])}<br>'
                   f'<span class="dim">{h(f["detail"])}</span></li>' for f in worked[:8])
    more = (f'<p class="dim" style="margin:8px 0 0">{plural(len(worked) - 8, "more is", "more are")} marked &ldquo;May have worked&rdquo; under Findings.</p>'
            if len(worked) > 8 else "")
    tile = lambda v, k: f"<div><b>{v}</b><span class=dim>{k}</span></div>"
    warn = "".join(f"<li>{h(w)}</li>" for w in r["warnings"])
    found = [(x, counts[x]) for x in SEVERITIES[:4]]
    mix = ('<div class="mix"><h3>Findings by severity</h3><div class="stack">'
           + "".join(f'<i class="{x}" style="flex:{n}"></i>' for x, n in found if n) + "</div><dl>"
           + "".join(f"<div{'' if n else ' class=none'}><dt>{mark(x)}</dt><dd>{n:,}</dd></div>" for x, n in found) + "</dl></div>")
    parts.append(("start", f'''<section class="{"start" if worked or urgent else "calm"}"><h2>Start here</h2><div class="verdict"><div><p class="lead">{lead}</p>
<p class="dim">These are leads. An access log cannot prove that an attack worked, so confirm with application and server logs.</p>
{f'<ul class="todo">{todo}</ul>{more}' if todo else ""}</div>{mix}</div></section>
<section class="tiles">{tile(f"{s['requests']:,}", "requests")}{tile(f"{s['suspicious_requests']:,}", "suspicious requests")}
{tile(f"{s['ip_addresses']:,}", "IP addresses")}{tile(f"{len(people):,}", "suspicious addresses")}
{tile(f"{counts['critical'] + counts['high']:,}", "critical and high findings")}{tile(f"{len(rep['fuzzing_sessions']):,}", "fuzzing sessions")}</section>
{f'<section class="notes"><h3>Notes about this log</h3><ul>{warn}</ul></section>' if warn else ""}'''))
    spans = {f["id"]: (f["start"], f["end"]) for f in rep["findings"]}
    active = lambda a: lasted(min(spans[x["finding"]][0] for x in a["steps"]), max(spans[x["finding"]][1] for x in a["steps"]))
    known = {x["ip"]: x["reputation"]["verdict"] for x in rep["ip_addresses"]}
    bad = lambda ip: f" IP reputation: {known[ip].lower()}." if known.get(ip) in VERDICTS[:4] else ""
    def later(a):
        x, out = a["after_success"], ""
        if x.get("requests"):
            out += (f'<p class="after"><b>From the first sign of success on</b>, the server answered {plural(x["requests"], "request")} '
                    f'({human_bytes(x["bytes_sent"])}): ' + ", ".join(f'<code>{h(cut(p["path"], 70))}</code> &times;{p["count"]:,} ({human_bytes(p["bytes"])})'
                                                                       for p in x["pages"][:5]) + "</p>")
        if a["related"]:
            out += "<p class=after><b>Possibly connected:</b> " + ", ".join(f'{ipb(x["ip"])} ({h(x["why"])})' for x in a["related"][:5]) + "</p>"
        return out
    stories = "".join(
        f'<div class="scard"{active(a)}><h3>{ipb(a["ip"])} &nbsp;{mark(a["highest_severity"])} {flag if a["sign_of_success"] else ""}</h3>'
        f'<div class="dim">{plural(a["requests"], "request")}. Tactics: {h(", ".join(a["tactics"]))}.{bad(a["ip"])}</div><ol class="steps">'
        + "".join(f'<li><time>{clock(x["time"])}</time><span>{ref(x["finding"], x["title"])} ({x["count"]:,})</span></li>'
                  for x in a["steps"][:10])
        + (f'<li><span></span><span class="dim">and {len(a["steps"]) - 10:,} more</span></li>' if len(a["steps"]) > 10 else "")
        + f"</ol>{later(a)}</div>" for a in people[:25])
    section("attackers", "Who did what", "Each suspicious address with its actions in order (UTC). Select an address to "
            "filter the whole report by it.",
            (f'<p class="dim">Showing 25 of {len(people):,}. The rest are under Findings.</p>' if len(people) > 25 else "")
            + (f'<div class="people">{stories}</div>' if stories else '<p class="dim">No address stood out.</p>'))
    section("timeline", "Timeline", "Requests over time (UTC). Suspicious means matched by a signature, "
            "or part of a fuzzing or brute-force session.", chart(rep, shown))

    cards = []
    fz, note = capped(rep["fuzzing_sessions"])
    for x in fz:
        fact = lambda k, v: f"<div><dt>{k}</dt><dd>{v}</dd></div>"
        cards.append(
            f'<div class="scard"{lasted(x["start"], x["end"])}><h3>{ipb(x["ip"])} {h(x["type"])}</h3><dl class="facts">'
            + fact("Started (UTC)", h(x["start"][:19].replace("T", " ")))
            + fact("Ended (UTC)", h(x["end"][:19].replace("T", " ")))
            + fact("Duration", human_time(x["duration_seconds"]))
            + fact("Requests", f'{x["requests"]:,} ({x["distinct_paths"]:,} distinct paths)')
            + fact("Rate", f'{x["avg_per_second"]:,}/s average, {x["peak_per_second"]:,}/s peak')
            + fact("Mostly under", f'<code>{h(cut(x["target"], 120))}</code>')
            + fact("Statuses", pairs(x["statuses"]))
            + fact("Tool named in User-Agent", h(x["tool_from_user_agent"]) or "None")
            + fact("Extensions tried", pairs(x["extensions_tried"]) or "None")
            + fact("Follow-up on found paths", plural(x["follow_up_requests"], "request"))
            + fact("User-Agents", pairs(x["user_agents"], n=3))
            + fact("Evidence", f'{h(x["evidence_first"])} to<br>{h(x["evidence_last"])}')
            + "</dl><details><summary>First requests, in order</summary>"
            + "<br>".join(f"<code>{h(cut(u, 200))}</code>" for u in x["first_requests"]) + "</details>"
            + (f'<details><summary>Answers that differed from the rest ({x["different_answers_total"]:,})</summary>'
               + requests_table(x["different_answers"]) + "</details>" if x["different_answers"] else "")
            + (f'<details><summary>Follow-up requests ({x["follow_up_requests"]:,})</summary>'
               + requests_table(x["follow_up_samples"]) + "</details>" if x["follow_up_samples"] else "")
            + "</div>")
    section("fuzzing", "Fuzzing sessions", "When each burst started and ended, what was tried, and what it found.",
            note + ("".join(cards) or '<p class="dim">Nothing found.</p>'))
    section("bruteforce", "Login attacks", "Repeated attempts on one login page. An answer unlike the others "
            "may be a successful login.", table(
        ["Address", "Target", "Start (UTC)", "End (UTC)", "#Attempts", "Statuses", "Possible success"],
        [f'<td>{ipb(b["ip"])}</td><td><code>{h(cut(b["target"], 200))}</code></td>' + when(b["start"]) + when(b["end"])
         + num(b["attempts"]) + f'<td>{pairs(b["statuses"])}</td><td>'
         + (f'<details><summary>{b["different_answers_total"]:,} to check</summary>'
            + requests_table(b["different_answers"]) + "</details>" if b["possible_success"] else "No sign")
         + "</td>" for b in rep["brute_force"][:limit]])
            + "<h3>Spraying and credential stuffing (many addresses, few tries each)</h3>" + table(
        ["Target", "Start (UTC)", "End (UTC)", "#Attempts", "#Failed", "#Addresses", "Top User-Agent", "Addresses",
         "Possible success"],
        [f'<td><code>{h(cut(b["target"], 200))}</code></td>' + when(b["start"]) + when(b["end"]) + num(b["attempts"])
         + num(b["failed"]) + num(b["ip_count"])
         + f'<td><code>{h(cut(b["top_user_agent"], 150))}</code> ({b["top_user_agent_share"]:.0%})</td>'
         + "<td><details><summary>Show</summary>" + "<br>".join(ipb(i["ip"]) + f' ({i["count"]})' for i in b["ips"][:300])
         + "</details></td><td>" + ("<details><summary>To check</summary>" + requests_table(b["different_answers"])
                                     + "</details>" if b["possible_success"] else "No sign") + "</td>"
         for b in rep["distributed_logins"][:limit]]))
    rows, note = capped(rep["attack_groups"])
    section("attacks", "Attack signatures", "Grouped by technique and address. A 2xx answer does not prove "
            "success, and an error does not rule it out.", note + table(
        ["Severity", "Technique", "Codes", "Address", "#Hits", "#2xx", "First (UTC)", "Last (UTC)", "Requests"],
        [sev(g["severity"]) + f'<td>{h(g["name"])}</td><td>{tags(g)}</td><td>{ipb(g["ip"])}</td>' + num(g["count"])
         + num(g["answered_2xx"]) + when(g["first_seen"]) + when(g["last_seen"])
         + f'<td class="wide"><details><summary><code>{h(cut(g["samples"][0]["uri"], 90))}</code></summary>'
         + requests_table(g["samples"]) + "</details></td>" for g in rows]))
    rank = {"Malicious": "critical", "Listed": "high", "Suspicious": "medium", "Reported": "low"}

    def reputation(x):
        v, a = x["reputation"]["verdict"], x["reputation"]["abuseipdb"]
        facts = [f"On the list {n}" for n in x["reputation"]["lists"]]
        if a:
            facts += [f'AbuseIPDB score {a["score"]}%, {plural(a["reports"], "report")}',
                      ", ".join(filter(None, (a["country"], a["isp"], a["usage"], "Tor exit" if a["tor"] else ""))),
                      f'Last reported {a["last_reported"][:10]}' if a["last_reported"] else ""]
        label = f'<span class="sev {rank[v]}">{v}</span>' if v in rank else f'<span class="dim">{v}</span>'
        more = "<br>".join(h(f) for f in facts if f)
        return (f'<td class="rep" data-v="{VERDICTS.index(v)}">'
                + (f"<details><summary>{label}</summary>{more}</details>" if more else label) + "</td>")
    rp = r["reputation"]
    told = ([f"AbuseIPDB (reports of the last {rp['abuseipdb_days']} days)"] if rp["abuseipdb"] else []) + [h(b["name"]) for b in rp["lists"]]
    told = (f"Reputation comes from {', '.join(told)}, checked {clock(rp['checked'])} UTC. It is how an address is known at that time, "
            "not proof of what it did here, and addresses change hands." if told else
            "Reputation was not checked: use --bad-ips or --abuseipdb. Internal addresses have none.")
    rows, note = capped(rep["ip_addresses"])
    if len(rep["sites"]) > 1:
        section("sites", "Sites", "Sites or servers named in the log. Use --site to analyse one of them.", table(
            ["Site", "#Requests"], [f'<td>{h(x["site"])}</td>' + num(x["count"]) for x in rep["sites"]]))
    section("addresses", "IP addresses", f"Request counts per sender and the User-Agents each one used. {told}", note + table(
        ["Address", "Reputation", "#Requests", "#Suspicious", "Severity", "First (UTC)", "Last (UTC)", "#2xx", "#3xx", "#4xx",
         "#5xx", "#Peak/min", "#Sent", "Network", "User-Agents"],
        [f'<td>{ipb(x["ip"])}</td>' + reputation(x) + num(x["requests"]) + num(x["suspicious_requests"]) + sev(x["highest_severity"])
         + when(x["first_seen"]) + when(x["last_seen"]) + num(x["status_2xx"]) + num(x["status_3xx"])
         + num(x["status_4xx"]) + num(x["status_5xx"]) + num(x["peak_per_minute"])
         + f'<td class="n" data-v="{x["bytes_sent"]}">{human_bytes(x["bytes_sent"])}</td><td>{x["network"]}</td>'
         + f'<td class="wide" data-v="{x["user_agent_count"]}"><details><summary>{x["user_agent_count"]:,} seen'
         + "</summary>" + "<br>".join(f'<code>{h(cut(u["value"], 250))}</code> ({u["count"]:,})'
                                      for u in x["user_agents"][:50]) + "</details></td>" for x in rows]))
    rows, note = capped(rep["user_agents"])
    section("agents", "User-Agents", "Each User-Agent mapped to the addresses that sent it. The value is set by the "
            "client and can be forged, crawler names included.", note + table(
        ["User-Agent", "Class", "#Requests", "#Addresses", "First (UTC)", "Last (UTC)", "Addresses"],
        [f'<td class="wide"><code>{h(cut(u["user_agent"]))}</code></td><td class="t">{u["class"]}</td>'
         + num(u["requests"]) + num(u["ip_count"]) + when(u["first_seen"]) + when(u["last_seen"]) + "<td>"
         + (lambda items: items if u["ip_count"] <= 3 else
            f'<details><summary>Show {u["ip_count"]:,}</summary>{items}</details>')(
             "<br>".join(f'{ipb(i["ip"])} ({i["count"]:,})' for i in u["ips"][:200]))
         + "</td>" for u in rows]))
    simple = lambda items: table(["Path", "#Count"], [
        f'<td class="wide"><code>{h(cut(x["value"], 200))}</code></td>' + num(x["count"]) for x in items[:50]])
    section("paths", "Paths and responses", "What was requested most, what was missing, and what broke.",
            f'<p>Statuses: {pairs(s["statuses"], n=12)}<br>Methods: {pairs(s["methods"], n=12)}<br>'
            f'Data sent: {human_bytes(s["bytes_sent"])}</p>'
            "<details open><summary>Largest 2xx responses (possible data theft)</summary>"
            + table(["Address", "Time (UTC)", "Request", "#Size", "Evidence"],
                    [f'<td>{ipb(x["ip"])}</td>' + when(x["time"])
                     + f'<td class="wide"><code>{h(x["method"])} {h(cut(x["uri"], 200))}</code></td>'
                     + f'<td class="n" data-v="{x["size"]}">{human_bytes(x["size"])}</td><td class="dim">{h(x["evidence"])}</td>'
                     for x in rep["largest_responses"][:25]])
            + "</details><details><summary>Most requested paths</summary>" + simple(rep["top_paths"])
            + "</details><details><summary>Most requested missing paths (404)</summary>" + simple(rep["top_missing_paths"])
            + "</details><details><summary>Paths with server errors (5xx)</summary>" + simple(rep["server_error_paths"])
            + "</details>")
    odd = lambda items, label: table(
        ["Address", label, "#Count", "First (UTC)", "Last (UTC)", "Requests"],
        [f'<td>{ipb(x["ip"])}</td><td>{h(x.get("method", "Not HTTP"))}</td>' + num(x["count"]) + when(x["first_seen"])
         + when(x["last_seen"]) + "<td><details><summary>Show</summary>" + requests_table(x["samples"])
         + "</details></td>" for x in items[:limit]])
    section("other", "Methods, malformed requests and users", "Uncommon HTTP methods, request lines that are not "
            "HTTP (often TLS or port-scan probes), and logged-in user names.",
            "<h3>Uncommon methods</h3>" + odd(rep["unusual_methods"], "Method")
            + "<h3>Malformed request lines</h3>" + odd(rep["malformed_requests"], "Kind")
            + "<h3>User names in the log</h3>" + table(
                ["User", "#Requests", "First (UTC)", "Last (UTC)", "Addresses"],
                [f'<td>{h(u["user"])}</td>' + num(u["requests"]) + when(u["first_seen"]) + when(u["last_seen"])
                 + "<td>" + ", ".join(ipb(i["ip"]) for i in u["ips"][:10]) + "</td>"
                 for u in rep["authenticated_users"][:limit]]))
    ev = rep["evidence_files"]
    bad = [(f, x) for f in ev for x in f.get("unparsed_samples", [])]
    settings = ", ".join(f"{k}={v}" for k, v in r["settings"].items() if v not in ("", False))
    section("evidence", "Evidence and log integrity", "Hashes were taken before analysis. A gap or a step back in "
            "time can mean an outage, rotation, a clock change or deleted entries.",
            table(["File", "Format", "#Lines", "#Parsed", "#In scope", "#Unparsed", "#Time steps back", "First (UTC)",
                   "Last (UTC)", "SHA-256"],
                  [f'<td><code>{h(f["path"])}</code>' + (f'<br>{h(f["note"])}' if f.get("note") else "")
                   + f'</td><td>{h(f.get("format", ""))}</td>'
                   + "".join(num(f.get(k, 0)) for k in ("lines", "parsed", "in_scope", "unparsed", "time_steps_back"))
                   + when(f.get("first_entry", "")) + when(f.get("last_entry", ""))
                   + f'<td class="wide"><code>{f.get("sha256", "")}</code></td>' for f in ev])
            + f'<h3>Periods with no entries (over {r["settings"]["gap_hours"]} hours)</h3>'
            + table(["Scope", "Last entry before (UTC)", "First entry after (UTC)", "#Hours", "Evidence"],
                    [f'<td>{h(g["scope"])}</td>' + when(g["start"]) + when(g["end"])
                     + f'<td class="n" data-v="{g["hours"]}">{g["hours"]:,}</td><td>{h(g["evidence"])}</td>'
                     for g in rep["log_gaps"][:limit]])
            + "<h3>Lines that could not be parsed</h3>"
            + table(["File", "#Line", "Text"], [f'<td>{h(os.path.basename(f["path"]))}</td>' + num(x["line"])
                    + f'<td class="wide"><code>{h(x["text"])}</code></td>' for f, x in bad[:100]])
            + f'<h3>Run details</h3><p>{h(r["tool"])} (SHA-256 <code>{r["tool_sha256"]}</code>), generated {clock(r["generated"])} UTC, Python {h(r["python"])}, on {h(r["host"])}.<br>'
              f'<code>{h(r["command_line"])}</code><br>Settings: {h(settings)}<br>Rules: {r["rules"]["count"]:,}, '
              f'SHA-256 <code>{r["rules"]["sha256"]}</code>'
            + "".join(f"<br>{label}: {h(', '.join(r['rules'][k]))}" for label, k in
                      (("Custom rules", "custom"), ("Disabled rules", "disabled")) if r["rules"][k])
            + "".join(f'<br>IP list {h(b["name"])}: {b["entries"]:,} entries, SHA-256 <code>{b["sha256"]}</code>'
                      for b in r["reputation"]["lists"]) + "</p>")

    tabs = [("overview", "Overview", "start timeline attackers"), ("findings", "Findings", "list"),
            ("frameworks", "MITRE and OWASP", "mitre owasp"), ("details", "Attack details", "fuzzing bruteforce attacks"),
            ("traffic", "Traffic", "sites addresses agents paths other"), ("integrity", "Evidence", "evidence")]
    html_of = dict(parts)
    body = "".join(f'<div class="tab" id="{t}">' + "".join(html_of.get(k, "") for k in keys.split()) + "</div>" for t, _, keys in tabs)
    box = lambda ident, t, label: (f'<input id="{ident}" value="{clock(t)}" size="19" maxlength="20" autocomplete="off" '
                                   f'aria-label="{label} (UTC)" title="Change this time to filter the report">')
    title = h(r["case"] or "Access log report")
    cover = paper(rep, title, chart(rep, shown))
    css = CSS.replace("CASENAME", "".join(f"\\{ord(c):06x}" for c in visible(r["case"] or "Access log report")[:90]))
    digest = base64.b64encode(hashlib.sha256(JS.encode()).digest()).decode()
    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; img-src data:">
<link rel="icon" href="data:image/svg+xml;base64,{base64.b64encode(FAVICON.encode()).decode()}">
<title>{h(r["case"] or "Axtopsy report")}</title><style>{css}</style></head><body>
{cover}<div class="app"><div class="rail"><div class="brand">{LOGO}Axtopsy</div>
<dl class="case"><dt>Case</dt><dd><h1>{title}</h1></dd>{f'<dt>Examiner</dt><dd>{h(r["examiner"])}</dd>' if r["examiner"] else ""}</dl>
<nav class="links" aria-label="Report">{"".join(f'<a href="#{t}">{name}<i></i></a>' for t, name, _ in tabs)}</nav>
<footer><button id="print">Save report as PDF</button>{COPYRIGHT.replace("(c)", "&copy;")}<br>
<a href="{AUTHOR_URL}" target="_blank" rel="noopener noreferrer">{AUTHOR_URL.split("//")[1]}</a></footer></div>
<div><header class="bar"><div class="dim scope"><span>Period &nbsp;{box("from", s["first_request"], "From")} to {box("to", s["last_request"], "To")} UTC</span>
<button id="reset" hidden>Show the whole log</button></div>
<input id="q" type="search" placeholder="Filter by IP, path, code" aria-label="Filter the whole report"></header>
<main><p id="range" class="dim" role="status" hidden></p>{body}</main></div></div><div id="tip"></div><script>{JS}</script></body></html>"""
    with open(path, "w", encoding="utf-8", errors="backslashreplace") as f:
        f.write(page)


def print_summary(rep):
    s = rep["summary"]
    print(f"\n{plural(s['requests'], 'request')} from {plural(s['ip_addresses'], 'address', 'addresses')}, "
          f"{s['first_request']} to {s['last_request']}")
    print(f"{plural(s['suspicious_requests'], 'suspicious request')}, {plural(len(rep['findings']), 'finding')}\n")
    for w in rep["report"]["warnings"]:
        print("note: " + visible(w))
    worked = [f for f in rep["findings"] if f["sign_of_success"]]
    if worked:
        print("\nCheck first: may have worked")
        for f in worked[:10]:
            print(f"  {f['severity'].upper():<9} {visible(f['ip'] or '(several)'):<16} {f['title']} at {f['start']}")
    if rep["mitre_attack"]["techniques"]:
        print("\nMITRE ATT&CK v" + rep["mitre_attack"]["version"])
        for m in rep["mitre_attack"]["techniques"]:
            print(f"  {m['id']:<10} {m['name']:<54} {m['findings']:>4}  {m['tactic']}")
    print("\nOWASP Top 10:2025")
    for c in rep["owasp_top_10"]:
        print(f"  {c['code'][:3]} {c['name']:<38} {c['findings']:>4}  {c['highest_severity'].upper()}")
    if rep["fuzzing_sessions"]:
        print("\nFuzzing sessions (UTC)")
        for x in rep["fuzzing_sessions"][:15]:
            print(f"  {visible(x['ip']):<16} {x['start'][:19]} to {x['end'][:19]}  {x['requests']:>7,} req  "
                  f"{x['type']}" + (f" [{visible(x['tool_from_user_agent'])}]" if x["tool_from_user_agent"] else ""))
    if rep["findings"]:
        print("\nTop findings")
        for f in rep["findings"][:15]:
            print(f"  {f['severity'].upper():<9} {visible(f['ip'] or '(several)'):<16} {f['title']} ({f['count']:,})")
    print()


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------
def parse_offset(s):
    m = re.match(r"^([+-])(\d\d):?(\d\d)$", s)
    if not m:
        raise argparse.ArgumentTypeError("use a form like +02:00")
    int(m[2])
    return s


def offset_seconds(s):
    d = s[1:].replace(":", "")
    return (int(d[:2]) * 3600 + int(d[2:]) * 60) * (-1 if s[0] == "-" else 1)


def parse_when(s, end=False):
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        raise SystemExit(f"error: cannot read the time '{s}'; use 2026-12-24 or 2026-12-24T16:00")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    if end and len(s) == 10:
        dt += timedelta(days=1, microseconds=-1)
    return dt.timestamp()


# --------------------------------------------------------------------------
# IP reputation: local block lists, and AbuseIPDB when asked for
# --------------------------------------------------------------------------
ABUSEIPDB = "https://api.abuseipdb.com/api/v2/check"
ABUSEIPDB_DAYS = 90
VERDICTS = ("Malicious", "Listed", "Suspicious", "Reported", "No reports", "Not checked", "Internal")


class BadIPList:
    """A text file with one address or network per line. Anything after a space, comma, ; or # is ignored."""
    def __init__(self, path):
        self.name, self.nets = os.path.basename(path), defaultdict(set)
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError as e:
            raise SystemExit(f"error: cannot read the list {path}: {e.strerror}")
        self.sha256, self.entries = hashlib.sha256(data).hexdigest(), 0
        for line in data.decode("utf-8-sig", "replace").splitlines():
            word = re.split(r"[\s,;#]", line.strip().strip('"'), maxsplit=1)[0].strip('"')
            try:
                net = ipaddress.ip_network(word, strict=False)
            except ValueError:
                continue                        # comment, heading or other text
            self.nets[net.version, net.prefixlen].add(int(net.network_address))
            self.entries += 1
        if not self.entries:
            raise SystemExit(f"error: no IP addresses found in the list {path}; it needs one address or network per line")

    def __contains__(self, a):
        return any(version == a.version and int(a) >> (a.max_prefixlen - bits) << (a.max_prefixlen - bits) in nets
                   for (version, bits), nets in self.nets.items())


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):          # never pass the API key on to another address
        return None


def ask_abuseipdb(ip, key):
    query = urlencode({"ipAddress": ip, "maxAgeInDays": ABUSEIPDB_DAYS})
    ask = urllib.request.Request(f"{ABUSEIPDB}?{query}", headers={
        "Key": key, "Accept": "application/json", "User-Agent": f"Axtopsy/{VERSION}"})
    with urllib.request.build_opener(NoRedirect).open(ask, timeout=15) as answer:
        d = json.loads(answer.read(1_000_000))["data"]
    text = lambda k: str(d.get(k) or "")[:120]
    return {"score": int(d["abuseConfidenceScore"]), "reports": int(d.get("totalReports") or 0),
            "country": text("countryCode"), "isp": text("isp"), "usage": text("usageType"),
            "tor": bool(d.get("isTor")), "last_reported": text("lastReportedAt")}


def add_reputation(rep, lists, key, limit):
    """Give each address a verdict. Internal addresses are never sent anywhere."""
    rows, warnings = rep["ip_addresses"], rep["report"]["warnings"]
    answers, failed = {}, ""
    if key:
        ask = [x["ip"] for x in sorted(rows, key=lambda x: (SEV_RANK.get(x["highest_severity"], 9), -x["requests"]))
               if x["network"] == "external" and ipaddress.ip_address(x["ip"]).is_global]
        log(f"  asking AbuseIPDB about {plural(min(len(ask), limit), 'address', 'addresses')}")
        misses = 0
        for ip in ask[:limit]:
            try:
                answers[ip], misses = ask_abuseipdb(ip, key), 0
            except urllib.error.HTTPError as e:
                failed = {401: "the API key was not accepted", 429: "the daily limit of the API key was reached"}.get(
                    e.code, f"it answered with error {e.code}")
                misses += 1
                if e.code in (401, 403, 429) or misses == 3:
                    break
            except (OSError, ValueError, KeyError, TypeError) as e:
                failed = f"it could not be reached or understood ({type(e).__name__})"
                misses += 1
                if misses == 3:
                    break
        if failed:
            warnings.append(f"AbuseIPDB answered for {len(answers):,} of {min(len(ask), limit):,} addresses: {failed}.")
        if len(ask) > limit:
            warnings.append(f"AbuseIPDB was asked about the {limit:,} most important of {len(ask):,} external addresses. "
                            "Change this with --max-lookups.")
    for x in rows:
        found, hits = answers.get(x["ip"]), []
        if x["network"] == "external":
            a = ipaddress.ip_address(x["ip"])
            hits = [b.name for b in lists if a in b]
        score = found["score"] if found else -1
        x["reputation"] = {
            "verdict": "Internal" if x["network"] in ("internal", "loopback", "link-local") else "Not checked" if x["network"] != "external"
            else "Malicious" if score >= 75 else "Listed" if hits else "Suspicious" if score >= 25
            else "Reported" if found and found["reports"] else "No reports" if found or lists else "Not checked",
            "lists": hits, "abuseipdb": found or {}}
    rep["report"]["reputation"] = {
        "checked": iso(time.time()) if lists or key else "", "abuseipdb": bool(key), "abuseipdb_days": ABUSEIPDB_DAYS if key else 0,
        "lists": [{"name": b.name, "entries": b.entries, "sha256": b.sha256} for b in lists]}


def report_paths(out, case, created, formats):
    """<case>_<time>.<format>, or report_<time>.<format> without a case. Never the name of an existing file."""
    # Keep letters of any language; drop what Windows does not allow in names.
    name = re.sub(r'[<>:"/\\|?*\s_]+', "_", visible(case))
    name = name.encode("utf-8")[:120].decode("utf-8", "ignore").strip("_. ") or "report"
    stem = f"{name}_{re.sub('[-:]', '', created)}"
    n, unique = 1, stem
    while any(os.path.exists(os.path.join(out, f"{unique}.{f}")) for f in ("html", "json", "xml", "csv", "sha256")):
        n += 1
        unique = f"{stem}_{n}"
    return {f: os.path.join(out, f"{unique}.{f}") for f in formats}


def main():
    for stream in (sys.stdout, sys.stderr):      # Windows consoles may lack some characters
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    p = argparse.ArgumentParser(description=__doc__, epilog=f"{COPYRIGHT} - {AUTHOR_URL}",
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("inputs", nargs="*", help="log files, wildcards or folders")
    p.add_argument("-o", "--output", default="axtopsy_report", help="output folder (default: %(default)s)")
    p.add_argument("-f", "--format", default="all", help="html, json, xml, csv (timeline) or all; comma-separated (default: all)")
    p.add_argument("--case", default="", help="case name, used as the report title")
    p.add_argument("--examiner", default="", help="examiner name")
    g = p.add_argument_group("scope")
    g.add_argument("--from", dest="start_text", metavar="TIME", help="ignore entries before this time (UTC)")
    g.add_argument("--to", dest="end_text", metavar="TIME", help="ignore entries after this time (UTC)")
    g.add_argument("--ip", action="append", metavar="IP|CIDR", help="only this address or network (repeatable)")
    g.add_argument("--exclude-ip", action="append", metavar="IP|CIDR", help="leave out this address or network")
    g.add_argument("--site", action="append", metavar="NAME", help="only this site, if the log names it (repeatable)")
    g = p.add_argument_group("parsing")
    g.add_argument("--xff", action="store_true",
                   help="behind a proxy: take the client address from X-Forwarded-For, read from the right")
    g.add_argument("--trusted-proxy", action="append", metavar="IP|CIDR",
                   help="with --xff: a proxy with a public address, such as your CDN (repeatable); internal ones are trusted already")
    g.add_argument("--assume-offset", type=parse_offset, default="+00:00", metavar="+HH:MM",
                   help="time zone for timestamps that have none, IIS included; write --assume-offset=-05:00 "
                        "for negative values (default: UTC)")
    g.add_argument("--regex", help="custom line pattern with named groups: ip, ts and request (or method and "
                                   "uri), optionally status, size, ref, ua, user, xff")
    g = p.add_argument_group("IP reputation")
    g.add_argument("--bad-ips", action="append", metavar="FILE",
                   help="block list with one address or network per line (repeatable); works offline")
    g.add_argument("--abuseipdb", action="store_true",
                   help="look up external addresses at abuseipdb.com, which sends them the addresses; "
                        "put your API key in the environment variable ABUSEIPDB_KEY")
    g.add_argument("--max-lookups", type=int, default=100, help="most addresses to look up, worst first (default: 100)")
    g = p.add_argument_group("rules")
    g.add_argument("--rules", action="append", metavar="PATH",
                   help="also load this rule file or folder; same id replaces the built-in rule (repeatable)")
    g.add_argument("--disable-rule", action="append", metavar="ID", help="turn a rule off (repeatable)")
    g.add_argument("--list-rules", action="store_true", help="show all rules and exit")
    g.add_argument("--test-rules", action="store_true", help="check all rules against their examples and exit")
    g = p.add_argument_group("thresholds")
    g.add_argument("--fuzz-min", type=int, default=20, help="errors or payloads that make a fuzzing session (default: 20)")
    g.add_argument("--fuzz-gap", type=int, default=120, help="seconds of silence that end a session (default: 120)")
    g.add_argument("--brute-min", type=int, default=10, help="attempts that make a brute force (default: 10)")
    g.add_argument("--brute-gap", type=int, default=300, help="seconds of silence that end one (default: 300)")
    g.add_argument("--id-min", type=int, default=30, help="object IDs read in sequence (default: 30)")
    g.add_argument("--spray-ips", type=int, default=10, help="addresses that make password spraying (default: 10)")
    g.add_argument("--rate", type=int, default=300, help="requests per minute reported as high (default: 300)")
    g.add_argument("--ua-rotation", type=int, default=10, help="User-Agents per address worth a finding (default: 10)")
    g.add_argument("--gap-hours", type=float, default=6, help="hours without entries reported as a gap (default: 6)")
    g.add_argument("--max-events", type=int, default=20000, help="attack requests listed in JSON/XML (default: 20000)")
    g.add_argument("--html-rows", type=int, default=500, help="rows per HTML table (default: 500)")
    args = p.parse_args()
    try:
        rules = RuleSet(args.rules or [], args.disable_rule or [])
    except RuleError as e:
        raise SystemExit("error: " + visible_lines(str(e)))
    if args.list_rules:
        return list_rules(rules)
    if args.test_rules:
        return 1 if test_rules(rules) else 0
    if not args.inputs:
        p.error("name at least one log file or folder")

    key = os.environ.get("ABUSEIPDB_KEY", "").strip() if args.abuseipdb else ""
    if args.abuseipdb and not re.match(r"^[!-~]+$", key):
        p.error("--abuseipdb needs your API key in the environment variable ABUSEIPDB_KEY; the README shows how")
    bad_ips = [BadIPList(path) for path in args.bad_ips or []]
    formats = [f.strip().lower() for f in args.format.split(",") if f.strip()]
    if "all" in formats:
        formats = ["html", "json", "xml", "csv"]
    if not formats or set(formats) - {"html", "json", "xml", "csv"}:
        p.error("--format takes html, json, xml, csv or all")
    if args.regex:
        try:
            names = set(re.compile(args.regex).groupindex)
        except re.error as e:
            p.error(f"--regex is not valid: {e}")
        if not {"ip", "ts"} <= names or not ({"request"} & names or {"method", "uri"} <= names):
            p.error("--regex needs named groups ip, ts, and request (or method and uri)")
    try:
        only = [ipaddress.ip_network(x, strict=False) for x in args.ip or []]
        drop = [ipaddress.ip_network(x, strict=False) for x in args.exclude_ip or []]
        proxies = [ipaddress.ip_network(x, strict=False) for x in args.trusted_proxy or []]
    except ValueError as e:
        p.error(str(e))
    if proxies and not args.xff:
        p.error("--trusted-proxy only works together with --xff")
    sites = {x.lower() for x in args.site or []}
    lo = parse_when(args.start_text) if args.start_text else float("-inf")
    hi = parse_when(args.end_text, True) if args.end_text else float("inf")
    ip_ok = {}

    def allowed(ip):
        if ip not in ip_ok:
            try:
                a = ipaddress.ip_address(ip)
                ip_ok[ip] = (not only or any(a in n for n in only)) and not any(a in n for n in drop)
            except ValueError:
                ip_ok[ip] = not only
        return ip_ok[ip]

    started = time.time()
    files, skipped = collect_inputs(args.inputs)
    out = os.path.realpath(args.output)
    if not files:
        p.error("no log files found in the given folders")
    log(f"Axtopsy {VERSION}: {len(files)} file(s)")
    parser = Parser(offset_seconds(args.assume_offset), args.xff, args.regex, proxies)
    events, evidence, gaps, warnings = read_logs(
        files, parser, lambda e: lo <= e.ts <= hi and allowed(e.ip) and (not sites or e.host in sites), args.gap_hours * 3600)
    if skipped:
        warnings.append(f"{len(skipped)} file(s) in the given folders were skipped because their names do not look "
                        "like access logs. Name them directly to include them: "
                        + ", ".join(os.path.basename(s) for s in skipped[:10]))
    if not events:
        for w in warnings:
            log("note: " + visible(w))
        bad = [x for f in evidence for x in f.get("unparsed_samples", [])]
        if bad and not any(f.get("parsed") for f in evidence):
            raise SystemExit("error: this log format is not recognised. The first unreadable line is:\n  "
                             + visible(bad[0]["text"])[:300] + "\nDescribe it with --regex; the README has an example.")
        raise SystemExit("error: no log entries matched the --from, --to, --ip or --site filters.")
    log(f"  analysing {len(events):,} entries")
    a = Analysis(events, evidence, args, rules)
    a.run(gaps)
    rep = a.report(gaps, warnings, parser, started)
    add_reputation(rep, bad_ips, key, max(0, args.max_lookups))
    os.makedirs(out, exist_ok=True)
    targets = report_paths(out, args.case, rep["report"]["generated"], formats)
    for f, path in targets.items():
        if f == "html":
            write_html(rep, path, args.html_rows)
        elif f == "csv":
            write_csv(a, path)
        else:
            (write_json if f == "json" else write_xml)(rep, path)
    sums = re.sub(r"\.\w+$", ".sha256", next(iter(targets.values())))
    with open(sums, "w", encoding="utf-8", newline="\n") as f:       # the format that sha256sum -c reads
        f.writelines(f"{sha256(path)}  {os.path.basename(path)}\n" for path in targets.values())
    targets["sha256"] = sums
    print_summary(rep)
    for path in targets.values():
        print("wrote " + path)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit("\nstopped")
