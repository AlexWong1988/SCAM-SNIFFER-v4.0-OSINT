"""Online look-ups. TLS certificates are always verified. Fetching a suspicious page
is done as plain text only (nothing is executed) and never reaches private addresses."""
import concurrent.futures as cf, datetime as dt, http.client, ipaddress, json, re, socket, ssl, time, urllib.error, urllib.parse, urllib.request
from html import unescape
from pathlib import Path

import engine

UA = "ScamSniffer/4.1 (volunteer scam-checking tool)"
BROWSER_UA = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
POOL = cf.ThreadPoolExecutor(16, "net")


class NetError(Exception):
    pass


def tls(verify=True):
    """Windows only downloads some root certificates on demand, so Mozilla's list is loaded as well."""
    ctx = ssl.create_default_context()
    ca = Path(__file__).with_name("cacert.pem")
    if ca.exists():
        ctx.load_verify_locations(ca)
    if not verify:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    return ctx


TLS = tls()
UNKNOWN_ISSUER = {2, 19, 20, 21}  # often a company firewall re-signing traffic, so not evidence of a scam


def get(url, headers=None, data=None, timeout=12, limit=8_000_000):
    """Request to a known service (not to suspicious sites)."""
    req = urllib.request.Request(url, data=data, headers={"User-Agent": UA, "Accept": "*/*", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=TLS) as r:
            return r.read(limit)
    except urllib.error.HTTPError as e:
        why = {401: "key was rejected", 403: "refused the request", 404: "no record found", 429: "rate limit reached, wait and retry"}.get(e.code, "")
        raise NetError(f"HTTP {e.code}{': ' + why if why else ''}") from None
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as e:
        raise NetError(f"not reachable ({getattr(e, 'reason', e)})"[:140]) from None


def get_json(url, **kw):
    try:
        return json.loads(get(url, **kw))
    except ValueError:
        raise NetError("unexpected reply") from None


# ── DNS / registration / certificate ──────────────────────────────────────────
def public_ips(host, port=443):
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    return list(dict.fromkeys(i[4][0] for i in infos))


def is_public(ip):
    a = ipaddress.ip_address(ip.split("%")[0])
    a = getattr(a, "ipv4_mapped", None) or a
    return a.is_global and not a.is_multicast


def doh(name, rtype):
    d = get_json(f"https://dns.google/resolve?name={urllib.parse.quote(name)}&type={rtype}", timeout=8)
    return [a["data"].strip('"') for a in d.get("Answer", []) if a.get("type") == {"MX": 15, "TXT": 16, "NS": 2, "A": 1}[rtype]]


def dns_info(domain):
    base = engine.registrable(domain)
    jobs = {"a": POOL.submit(public_ips, domain), "mx": POOL.submit(doh, base, "MX"), "ns": POOL.submit(doh, base, "NS"),
            "txt": POOL.submit(doh, base, "TXT"), "dmarc": POOL.submit(doh, "_dmarc." + base, "TXT")}
    out = {}
    for k, j in jobs.items():
        try:
            out[k] = j.result(12)
        except Exception:
            out[k] = None
    txt, dm = out.pop("txt"), out.pop("dmarc")
    out["spf"] = None if txt is None else next((t for t in txt if "v=spf1" in t.lower()), "")
    out["dmarc"] = None if dm is None else next((t for t in dm if "v=dmarc1" in t.lower()), "")
    return out


def rdap(domain):
    base = engine.registrable(domain)
    d = get_json(f"https://rdap.org/domain/{urllib.parse.quote(base)}", timeout=12)
    ev = {e.get("eventAction"): e.get("eventDate", "") for e in d.get("events", [])}
    reg = ev.get("registration", "")
    age = None
    try:
        age = (dt.date.today() - dt.date.fromisoformat(reg[:10])).days
    except ValueError:
        pass
    def vcard(e):
        for item in (e.get("vcardArray") or [None, []])[1]:
            if item and item[0] == "fn":
                return str(item[3])
    registrar = next((vcard(e) for e in d.get("entities", []) if "registrar" in e.get("roles", [])), None)
    abuse = None
    for e in d.get("entities", []):
        for s in e.get("entities", []) or []:
            if "abuse" in (s.get("roles") or []):
                abuse = next((str(i[3]) for i in (s.get("vcardArray") or [None, []])[1] if i and i[0] == "email"), abuse)
    return {"domain": base, "registered": reg[:10], "expires": ev.get("expiration", "")[:10], "age_days": age, "registrar": registrar,
            "abuse_email": abuse, "status": (d.get("status") or [])[:6]}


class _Pinned(http.client.HTTPConnection):
    """Connects to an address already checked as public, so DNS cannot be swapped after the check."""
    def __init__(self, host, port, ip, tls, timeout):
        super().__init__(host, port, timeout=timeout)
        self.ip, self.tls = ip, tls

    def connect(self):
        self.sock = socket.create_connection((self.ip, self.port), self.timeout)
        if self.tls:
            self.sock = self.tls.wrap_socket(self.sock, server_hostname=self.host)


def _public_target(host, port):
    ips = public_ips(host, port)
    if not ips:
        raise NetError("the site name does not exist or is offline")
    if not all(is_public(i) for i in ips):
        raise NetError("blocked: the address points inside a private network")
    return sorted(ips, key=lambda i: ":" in i)[0]


def certificate(host, port=443):
    try:
        ip = _public_target(host, port)
        with socket.create_connection((ip, port), 8) as raw, TLS.wrap_socket(raw, server_hostname=host) as s:
            c = s.getpeercert()
        get_ = lambda k: next((v for part in c.get(k, ()) for n, v in part if n == "organizationName"), None)
        start = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(c["notBefore"]), dt.timezone.utc)
        return {"valid": True, "issuer": get_("issuer"), "organisation": get_("subject"), "issued": f"{start:%Y-%m-%d}",
                "issued_days": (dt.datetime.now(dt.timezone.utc) - start).days, "names": [v for _, v in c.get("subjectAltName", ())][:15]}
    except ssl.SSLCertVerificationError as e:
        if e.verify_code in UNKNOWN_ISSUER:
            return {"valid": None, "error": "could not be verified on this network"}
        return {"valid": False, "error": e.verify_message}
    except NetError as e:
        return {"valid": None, "error": str(e)}
    except (OSError, ssl.SSLError) as e:
        return {"valid": None, "error": f"no secure connection ({type(e).__name__})"}


def visit(url, hops=8, keep=False):
    """Follow redirects and read the landing page as text. Never runs scripts or submits anything."""
    chain, seen, relaxed = [], set(), set()
    out = {"chain": chain, "findings": []}
    for _ in range(hops):
        s = urllib.parse.urlsplit(url)
        if s.scheme not in ("http", "https") or not s.hostname:
            chain.append({"url": url[:500], "status": "stopped", "note": "leads to an app or a non-web link"})
            break
        if url in seen:
            chain.append({"url": url[:500], "status": "loop"})
            break
        seen.add(url)
        conn = None
        try:
            host = engine.clean_host(s.hostname)
            port = s.port or (443 if s.scheme == "https" else 80)
            if port not in (80, 443, 8080, 8443, 8000, 8888):
                raise NetError(f"blocked: unusual port {port}")
            ip = _public_target(host, port)
            conn = _Pinned(host, port, ip, (tls(False) if host in relaxed else TLS) if s.scheme == "https" else None, 10)
            path = urllib.parse.quote(urllib.parse.urlunsplit(("", "", s.path or "/", s.query, "")), safe="/%?=&:;,+@!$'()*~[]#")
            conn.request("GET", path, headers={"User-Agent": BROWSER_UA, "Accept": "text/html,*/*;q=0.5", "Accept-Language": "en-SG,en", "Accept-Encoding": "identity"})
            r = conn.getresponse()
            chain.append({"url": url[:500], "status": r.status, "ip": ip})
            loc = r.getheader("Location")
            if r.status in (301, 302, 303, 307, 308) and loc:
                url = urllib.parse.urljoin(url, loc)
                continue
            ctype = (r.getheader("Content-Type") or "").lower()
            disp = (r.getheader("Content-Disposition") or "").lower()
            body = r.read(3_000_000 if keep else 600_000)
            if keep:
                out["_body"], out["_headers"] = body, r.getheaders()
            if "attachment" in disp or "android.package" in ctype or "octet-stream" in ctype or "msdownload" in ctype:
                out["findings"].append({"weight": .6, "types": ["malware"], "title": "The link downloads a file instead of opening a page", "why": "Do not open the file. App files (.apk) are a common way to take over phones.", "evidence": disp[:120] or ctype})
                break
            m = re.search(rb"<meta[^>]+http-equiv=[\"']?refresh[^>]+url=([^\"'>\s]+)", body, re.I)
            if m and len(body) < 20_000:
                url = urllib.parse.urljoin(url, unescape(m.group(1).decode("utf-8", "replace")))
                continue
            _page(out, url, host, body.decode("utf-8", "replace"), r.status)
            break
        except ssl.SSLCertVerificationError as e:
            if e.verify_code in UNKNOWN_ISSUER and host not in relaxed:
                relaxed.add(host)  # only reads public text and sends nothing private, so carry on
                seen.discard(url)
                continue
            chain.append({"url": url[:500], "status": "bad certificate", "note": e.verify_message})
            out["findings"].append({"weight": .3, "types": ["phishing"], "title": "The site's security certificate is not valid", "why": "Genuine banks and agencies keep valid certificates.", "evidence": e.verify_message or ""})
            break
        except (NetError, OSError, ValueError, http.client.HTTPException) as e:
            chain.append({"url": url[:500], "status": "unreachable", "note": str(e)[:160]})
            break
        finally:
            if conn:
                conn.close()
    out["final"] = chain[-1]["url"] if chain else url
    return out


def _page(out, url, host, html, status):
    t = re.search(r"(?is)<title[^>]*>(.*?)</title>", html)
    title = unescape(re.sub(r"\s+", " ", t.group(1))).strip()[:200] if t else ""
    text = unescape(re.sub(r"\s+", " ", re.sub(r"(?s)<[^>]+>", " ", re.sub(r"(?is)<(script|style|noscript)\b.*?</\1>", " ", html)))).strip()
    pw = bool(re.search(r"(?i)<input[^>]+type=[\"']?password", html))
    card = bool(re.search(r"(?i)<input[^>]+(?:name|id|placeholder|autocomplete)=[\"'][^\"']*(?:cc-?num|card.?n|cvv|cvc|otp|nric)", html))
    out["page"] = {"title": title, "status": status, "text": text[:1500], "password_field": pw, "card_field": card}
    f = out["findings"]
    if engine.is_official(host):
        return
    low = f"{title} {text[:4000]}".lower()
    brand = next((b for b in engine.OFFICIAL if re.search(rf"\b{b}\b", low) and b not in ("google", "facebook", "instagram", "apple", "whatsapp", "telegram", "microsoft", "grab", "amazon")), None)
    in_title = next((b for b in engine.OFFICIAL if re.search(rf"\b{b}\b", title.lower())), None)
    if pw or card:
        what = "card, OTP or NRIC details" if card else "a password"
        b = in_title or brand
        f.append({"weight": .75 if b else .2, "types": ["phishing"] if b else [], "title": f"Page mentions '{b}' and asks for {what}" if b else f"Page asks for {what}",
                  "why": "A page using a trusted name on an unofficial site to collect details is phishing." if b else "Only fill this in if you are certain who runs the site.", "evidence": title})
    elif in_title:
        f.append({"weight": .3, "types": ["phishing"], "title": f"Page title uses the name '{in_title}' on an unofficial site", "why": "May be a news article or a reseller. Read the page before deciding.", "evidence": title})
    if re.search(r"(?i)href=[\"'][^\"']+\.apk", html):
        f.append({"weight": .65, "types": ["malware"], "title": "Page offers an Android app file (.apk)", "why": "Real apps come from the Play Store or App Store.", "evidence": title})
    if status >= 400:
        out["page"]["note"] = f"The site answered with error {status}. It may have been taken down, or hides itself from checkers."


# ── Threat feeds (downloaded, then matched on this PC so links stay private) ──
class Feeds:
    SOURCES = {"openphish": "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
               "phishing_army": "https://phishing.army/download/phishing_army_blocklist.txt"}

    def __init__(self, folder):
        self.folder = Path(folder) / "feeds"
        self.folder.mkdir(parents=True, exist_ok=True)
        self.hosts, self.info = {}, {}
        for n in self.SOURCES:
            self._load(n)

    def _load(self, name):
        p = self.folder / f"{name}.txt"
        if not p.exists():
            self.hosts[name], self.info[name] = set(), {"count": 0, "updated": None}
            return
        s = set()
        for line in p.read_text("utf-8", "replace").splitlines():
            line = line.strip().lower()
            if line and line[0] != "#":
                try:
                    h = urllib.parse.urlsplit(line).hostname if "://" in line else line
                except ValueError:
                    continue
                if h and h not in engine.FREE_HOSTS and h not in engine.SHORTENERS and not engine.is_official(h):
                    s.add(h)
        self.hosts[name] = s
        self.info[name] = {"count": len(s), "updated": dt.datetime.fromtimestamp(p.stat().st_mtime).isoformat(timespec="minutes")}

    def stale(self):
        return any(not i["updated"] or dt.datetime.now() - dt.datetime.fromisoformat(i["updated"]) > dt.timedelta(hours=12) for i in self.info.values())

    def update(self):
        def one(item):
            name, url = item
            try:
                raw = get(url, timeout=40, limit=30_000_000)
                if len(raw) < 200:
                    raise NetError("empty feed")
                tmp = self.folder / f"{name}.tmp"
                tmp.write_bytes(raw)
                tmp.replace(self.folder / f"{name}.txt")
                self._load(name)
                self.info[name]["error"] = None
            except (NetError, OSError) as e:
                self.info[name]["error"] = str(e)
        list(POOL.map(one, self.SOURCES.items()))
        return self.info

    def match(self, host):
        p = host.split(".")
        names = {".".join(p[i:]) for i in range(len(p) - 1)}
        return [n for n, s in self.hosts.items() if names & s]


# ── Optional services that need the volunteer group's own free key ────────────
def virustotal(host, key):
    a = get_json(f"https://www.virustotal.com/api/v3/domains/{urllib.parse.quote(host)}", headers={"x-apikey": key})["data"]["attributes"]
    s = a.get("last_analysis_stats", {})
    return {"malicious": int(s.get("malicious", 0)), "suspicious": int(s.get("suspicious", 0)), "total": sum(int(v) for v in s.values())}


def safebrowsing(urls, key):
    body = {"client": {"clientId": "scamsniffer", "clientVersion": "4.1"}, "threatInfo": {
        "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
        "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"], "threatEntries": [{"url": u} for u in urls]}}
    d = get_json("https://safebrowsing.googleapis.com/v4/threatMatches:find", data=json.dumps(body).encode(),
                 headers={"Content-Type": "application/json", "X-Goog-Api-Key": key})
    return sorted({m["threatType"] for m in d.get("matches", [])})


def urlhaus(host, key):
    d = get_json("https://urlhaus-api.abuse.ch/v1/host/", data=urllib.parse.urlencode({"host": host}).encode(), headers={"Auth-Key": key})
    return {"listed": d.get("query_status") == "ok", "count": int(d.get("url_count") or 0)}


def urlscan(host):
    d = get_json(f"https://urlscan.io/api/v1/search/?size=5&q={urllib.parse.quote('page.domain:' + json.dumps(host))}")
    return [{"time": r["task"]["time"][:10], "title": (r.get("page") or {}).get("title", ""), "link": r.get("result", "")} for r in d.get("results", [])
            if str(r.get("result", "")).startswith("https://urlscan.io/")]


# ── Combined domain look-up used by the analyser and the Domain tool ──────────
def recon(host, feeds, keys, active=False, url=None):
    host = engine.clean_host(host)
    official = engine.is_official(host)
    jobs = {"dns": POOL.submit(dns_info, host), "rdap": POOL.submit(rdap, host), "urlscan": POOL.submit(urlscan, host)}
    if active:
        jobs["cert"] = POOL.submit(certificate, host)
        jobs["visit"] = POOL.submit(visit, url or f"https://{host}/")
    if keys.get("virustotal"):
        jobs["virustotal"] = POOL.submit(virustotal, host, keys["virustotal"])
    if keys.get("safebrowsing") and url:
        jobs["safebrowsing"] = POOL.submit(safebrowsing, [url], keys["safebrowsing"])
    if keys.get("urlhaus"):
        jobs["urlhaus"] = POOL.submit(urlhaus, host, keys["urlhaus"])
    res = {"host": host, "official": official, "findings": [], "errors": {}, "feeds": feeds.match(host)}
    end = time.monotonic() + 45
    for k, j in jobs.items():
        try:
            res[k] = j.result(max(.1, end - time.monotonic()))
        except NetError as e:
            res["errors"][k] = str(e)
        except Exception as e:
            res["errors"][k] = f"failed ({type(e).__name__})"
    f = res["findings"]
    def add(w, types, title, why, ev=""):
        f.append({"weight": w, "types": types, "title": title, "why": why, "evidence": ev or engine.defang(host)})
    if res["feeds"]:
        add(.9, ["phishing"], "Listed in a public phishing feed", "Reported as phishing by the security community.", ", ".join(res["feeds"]))
    shared = any(engine.under(host, d) for d in engine.FREE_HOSTS | engine.SHORTENERS)
    r = res.get("rdap") or {}
    if r.get("age_days") is not None and not shared and not official:
        a = r["age_days"]
        if a < 30:
            add(.6, ["phishing"], f"Website name registered only {a} day(s) ago", "Scam sites are usually days or weeks old.", f"{r['domain']} registered {r['registered']}")
        elif a < 180:
            add(.35, [], f"Website name is new ({a} days old)", "Established organisations have older names.", f"{r['domain']} registered {r['registered']}")
    d = res.get("dns") or {}
    if d.get("a") == []:
        add(.05, [], "Site name does not resolve right now", "It may have been taken down already, or was mistyped.")
    v = res.get("virustotal")
    if v and (v["malicious"] or v["suspicious"]):
        add(min(.95, .3 + .15 * v["malicious"]), ["phishing"], f"VirusTotal: {v['malicious']} of {v['total']} engines flag this site", "Independent security vendors reported it.")
    if res.get("safebrowsing"):
        add(.9, ["phishing"], "Google Safe Browsing lists this link", ", ".join(res["safebrowsing"]))
    if (res.get("urlhaus") or {}).get("listed"):
        add(.85, ["malware"], "URLhaus lists this site for malware", f"{res['urlhaus']['count']} reported link(s).")
    c = res.get("cert") or {}
    if c.get("valid") is False:
        add(.25, ["phishing"], "Security certificate is not valid", c.get("error", ""))
    vis = res.get("visit")
    if vis:
        for x in vis["findings"]:
            f.append(x)
        final = urllib.parse.urlsplit(vis["final"]).hostname or ""
        if final and engine.registrable(final) != engine.registrable(host):
            res["landed_on"] = final
            for x in engine.inspect_url(vis["final"])["findings"]:
                add(x["weight"], ["phishing"] if x["weight"] >= .3 else [], "Final destination: " + x["title"], x["why"], engine.defang(final))
            if feeds.match(final):
                add(.9, ["phishing"], "Final destination is in a public phishing feed", "The link redirects to a reported site.", engine.defang(final))
    return res
