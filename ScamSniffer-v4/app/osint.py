"""OSINT scanner: searches public sources for Singapore scam chatter, triages and stores hits."""
import datetime as dt, email.utils, hashlib, json, re, threading, time, urllib.parse
from html import unescape
from xml.etree import ElementTree as ET

import engine, net
from vault import now

KEYWORDS = {
    "Scam reports": ["Singapore scam alert", "Singapore phishing scam", "Singapore investment scam warning", "Singapore job scam recruitment",
                     "Singapore love scam", "Singapore crypto scam", "Singapore bank scam SMS OTP", "Singapore CPF scam", "Singapore police impersonation scam",
                     "Singapore malware APK scam"],
    "Misinformation & POFMA": ["Singapore fake news POFMA", "Singapore disinformation campaign", "Singapore foreign interference online",
                               "Singapore deepfake minister video"],
    "Forum chatter": ["kena scam Singapore", "scam or not Singapore", "got scammed Singapore help", "Singapore WhatsApp scam group",
                      "Singapore Telegram investment scam", "Carousell scammer Singapore", "ponzi scheme Singapore"],
    "Data leaks & phishing": ["Singapore data breach", "Singapore Singpass phishing", "Singapore bank phishing site", "Singapore NRIC leaked"],
}
SOURCES = {"feeds": "Phishing lists: Singapore names", "urlscan": "Newly scanned sites: Singapore names", "gnews": "Google News (Singapore)", "bingnews": "Bing News", "police": "Police & ScamShield advisories", "hwz": "HardwareZone forum",
           "cna": "CNA headlines", "bluesky": "Bluesky posts", "reddit": "Reddit", "telegram": "Telegram mentions", "facebook": "Facebook & Instagram mentions"}
DEFAULT_SOURCES = ["feeds", "urlscan", "gnews", "bingnews", "police", "hwz", "cna", "bluesky"]
DORKS = {
    "Forum discussions": ["site:reddit.com singapore scam", "site:reddit.com/r/singapore scam OR phishing OR fraud", "site:hardwarezone.com.sg scam OR kena OR cheated",
                          "site:mothership.sg scam OR fraud", "site:mustsharenews.com scam"],
    "Phishing sites": ['intitle:"DBS" OR intitle:"OCBC" OR intitle:"UOB" login -site:dbs.com.sg -site:ocbc.com -site:uob.com.sg',
                       'intitle:"Singpass" login -site:singpass.gov.sg', 'intitle:"CPF" login -site:cpf.gov.sg'],
    "Telegram & social": ["site:t.me singapore investment group", "site:t.me singapore earn money", "site:x.com singapore scam alert",
                          'site:facebook.com "singapore" "kena scam"', "site:instagram.com singapore fake account scam"],
    "Paste sites": ["site:pastebin.com singapore scam", "site:rentry.co singapore scam"],
}
RELEVANT = re.compile(r"scam|phish|fraud|cheat|fake|imperson|malware|ponzi|kena|syndicate|money mule|hack|breach|leak|deepfake|pofma|disinform|misinform|swindl|launder|诈骗|骗", re.I)
SG = re.compile(r"singapore|\bsg\b|singpass|\bcpf\b|\bdbs\b|\bocbc\b|\buob\b|\bmas\b|\bspf\b|\bhdb\b|carousell|scamshield|shopee|新加坡|狮城", re.I)
HIGH = re.compile(r"victims?|lost (?:at least |over |more than )?(?:s?\$|sgd)|\bmillion|arrest|police (?:report|advisory|warn)|syndicate|convicted|jailed|malware|data breach|leaked|new variant", re.I)


def strip(s):
    s = unescape(s or "")
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", s))).strip()


def iso(s):
    try:
        return email.utils.parsedate_to_datetime(s).astimezone().isoformat(timespec="minutes")[:16]
    except (TypeError, ValueError):
        try:
            return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone().isoformat(timespec="minutes")[:16]
        except (ValueError, AttributeError):
            return ""


DESKTOP_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"


# Where volunteers look by hand. Each opens a normal browser tab; the platforms do not allow automated searching.
PLATFORMS = [
    ["Facebook & Instagram ads", "https://www.facebook.com/ads/library/?active_status=active&ad_type=all&country=SG&search_type=keyword_unordered&q={q}", "Ads running in Singapore now. No sign-in needed."],
    ["Facebook posts", "https://www.facebook.com/search/posts/?q={q}", ""], ["Facebook pages", "https://www.facebook.com/search/pages/?q={q}", "Good for fake brand and agency pages."], ["Facebook groups", "https://www.facebook.com/search/groups/?q={q}", ""],
    ["Facebook Marketplace", "https://www.facebook.com/marketplace/singapore/search?query={q}", ""], ["Instagram", "https://www.instagram.com/explore/search/keyword/?q={q}", ""],
    ["TikTok", "https://www.tiktok.com/search?q={q}", ""], ["X", "https://x.com/search?f=live&q={q}", ""], ["Threads", "https://www.threads.com/search?q={q}", ""], ["YouTube", "https://www.youtube.com/results?search_query={q}", ""],
    ["Telegram (public)", "https://www.google.com/search?q=site%3At.me+{q}", "Uses Google to find public channels."], ["Carousell", "https://www.carousell.sg/search/{q}", ""],
    ["Reddit", "https://www.reddit.com/search/?sort=new&q={q}", ""], ["HardwareZone", "https://www.google.com/search?q=site%3Aforums.hardwarezone.com.sg+{q}", ""], ["LinkedIn posts", "https://www.linkedin.com/search/results/content/?keywords={q}", ""],
    ["Google Ads Transparency", "https://adstransparency.google.com/?region=SG&query={q}", "Who paid for a Google ad."], ["Google", "https://www.google.com/search?q={q}", ""], ["Google, past week", "https://www.google.com/search?tbs=qdr:w&q={q}", ""],
]
THEMES = {
    "Job scams": ["part time job earn daily like video", "work from home easy task commission singapore", "hiring data entry no experience telegram"],
    "Investment scams": ["guaranteed profit trading signal singapore", "crypto investment group singapore join", "stock tips whatsapp group singapore"],
    "Fake celebrity or minister endorsements": ["prime minister investment platform", "singapore minister trading app", "celebrity recommends investment singapore"],
    "Bank and agency impersonation": ["DBS customer service", "Singpass support", "ScamShield helpline", "MAS refund", "CPF withdrawal help"],
    "Loan scams": ["fast cash loan singapore whatsapp", "licensed moneylender instant approval", "loan no credit check singapore"],
    "Fake shops and tickets": ["concert ticket singapore cheap transfer", "clearance sale singapore 90% off", "pre-order deposit paynow"],
    "Rental scams": ["room for rent singapore deposit viewing", "hdb whole unit cheap rent owner overseas"],
    "App and malware lures": ["cleaning service singapore promotion app download", "aircon servicing $ apk", "seafood delivery singapore app order"],
    "Account and SIM buying (mules)": ["rent bank account singapore", "buy singpass account", "sell sim card singapore cash"],
    "Money recovery scams": ["recover scammed money singapore", "crypto recovery expert"],
    "Escort and deposit scams": ["escort singapore deposit", "local girl telegram singapore"],
}


def rss(url):
    raw = net.get(url, headers={"User-Agent": DESKTOP_UA}, timeout=12)
    if b"<!DOCTYPE" in raw[:2000].upper() or b"<!ENTITY" in raw[:4000].upper():
        raise net.NetError("not a news feed")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        raise net.NetError("not a news feed") from None
    return [{"title": strip(i.findtext("title")), "url": (i.findtext("link") or "").strip(), "snippet": strip(i.findtext("description"))[:500],
             "date": iso(i.findtext("pubDate")), "site": strip(i.findtext("source"))} for i in root.iter("item")]


def bing_news(q):
    out = rss("https://www.bing.com/news/search?format=rss&cc=sg&q=" + urllib.parse.quote(q))
    for r in out:  # replace Bing's click-tracking link with the article's own address
        real = urllib.parse.parse_qs(urllib.parse.urlsplit(r["url"]).query).get("url", [""])[0]
        r["url"] = real if real.startswith("http") else r["url"]
        r["site"] = r["site"] or urllib.parse.urlsplit(r["url"]).hostname or ""
    return out


def site_search(q, *domains, span="90d"):
    """Google News also indexes public posts on these sites; their own search blocks automated use."""
    return [r for d in domains for r in gn(f"site:{d} {q} when:{span}")[:25]]


def bluesky(q):
    d = net.get_json("https://api.bsky.app/xrpc/app.bsky.feed.searchPosts?limit=25&sort=latest&q=" + urllib.parse.quote(q))
    out = []
    for p in d.get("posts", []):
        t = p.get("record", {}).get("text", "")
        out.append({"title": t[:140], "snippet": t[:500], "date": iso(p["record"].get("createdAt", "")), "site": "@" + p["author"]["handle"],
                    "url": f"https://bsky.app/profile/{p['author']['did']}/post/{p['uri'].rsplit('/', 1)[-1]}"})
    return out


gn = lambda q: rss("https://news.google.com/rss/search?hl=en-SG&gl=SG&ceid=SG:en&q=" + urllib.parse.quote(q))
BRANDS = ["singpass", "dbs", "posb", "ocbc", "uob", "cpf", "iras", "singpost", "speedpost", "singtel", "starhub", "ninjavan", "carousell", "ezlink", "simplygo", "scamshield", "fairprice", "trustbank"]
LOOSE = re.compile("|".join(BRANDS) + r"|gov-?sg|sgov|ocbo|0cbc|lta-?sg|erp-?sg|ica-?sg|mom-?sg")


# Also ordinary names abroad (CPF is a Brazilian tax number), so these need a second clue.
COMMON = {"dbs", "uob", "cpf", "iras", "simplygo", "ezlink", "speedpost", "trustbank"}
FLAGGED = re.compile(r"suspected phishing|deceptive site|dangerous site", re.I)
CLUE = re.compile(r"login|verify|secure|bank|sg|singap|digi|posb|account|otp|token|refund|reward|card|update|support|help")


def _weak(brand, host, title=""):
    if brand not in COMMON or FLAGGED.search(title):
        return False
    base, free = engine.registrable(host), any(engine.under(host, d) for d in engine.FREE_HOSTS)
    name = (host if free else base.rsplit(".", 1)[0]).replace(brand, " ", 1)
    return not ((brand in base or free) and CLUE.search(name)) and not re.search(r"singapore|digibank|posb|provident|paylah|infinity|\btmrw\b", title, re.I)


def _imitates(host, title=""):
    """Reason why a site name looks like a fake Singapore brand, or None."""
    if engine.is_official(host):
        return None
    for f in engine.inspect_url("https://" + host)["findings"]:
        if "Pretends to be a .gov.sg" in f["title"] or ("but is not its website" in f["title"] and any(f"'{b}'" in f["title"] and not _weak(b, host, title) for b in BRANDS)):
            return f["title"]


def grade(host, title=""):
    """How likely a brand-like site is a fake. A name alone is never enough for high."""
    base, first = engine.registrable(host), engine.registrable(host).split(".")[0]
    if FLAGGED.search(title):
        return "high"
    if re.search(r"for sale|zum verkauf|parked|domain name", title, re.I) or (first in BRANDS and re.search(r"\.(com?\.)?(?!cc|tv|me|io|co|to|ws|pw)[a-z]{2}$", base[len(first):])):
        return "low"
    throwaway = base.rsplit(".", 1)[-1] in engine.RISKY_TLDS | {"cc"} or any(engine.under(host, d) for d in engine.FREE_HOSTS)
    lure = bool(re.search(r"login|verify|secure|auth|pay|wallet|refund|reward|claim|help|support|update|otp|token|gov", host) or re.search(r"log ?in|sign ?in|verify|security check", title, re.I))
    return "high" if throwaway and lure else "medium" if throwaway or lure else "low"


def site_row(host, why, date="", url="", snippet="", priority="high"):
    return {"priority": priority, "title": host, "url": url or f"https://{host}/", "snippet": snippet or why, "date": date, "site": why, "target": host}


def hunt_feeds(feeds):
    for _ in range(90):  # the first download may still be running
        if all(i["updated"] or i.get("error") for i in feeds.info.values()):
            break
        time.sleep(0.5)
    if not any(feeds.hosts.values()):
        raise net.NetError("the phishing lists could not be downloaded")
    hosts = [h for s in feeds.hosts.values() for h in s if LOOSE.search(h)]
    found = [(h, w) for h in dict.fromkeys(hosts) if (w := _imitates(h))]
    live = list(net.POOL.map(lambda x: bool(net.public_ips(x[0], 443)), found[:600]))
    return [site_row(h, w, snippet=f"{w}. On a public phishing list and still online.") for (h, w), up in zip(found, live) if up]


def hunt_urlscan():
    out, seen = [], set()
    groups = [BRANDS[i:i + 6] for i in range(0, len(BRANDS), 6)]
    for i, g in enumerate(groups):
        if i:
            time.sleep(1.5)
        for field, star in (("page.domain", "*"), ("page.title", "")):
            q = f"{field}:({' OR '.join(b + star for b in g)}) AND date:>now-7d"
            d = net.get_json("https://urlscan.io/api/v1/search/?size=100&q=" + urllib.parse.quote(q), timeout=20)
            for r in d.get("results", []):
                p = r.get("page") or {}
                h, title = (p.get("domain") or "").lower(), (p.get("title") or "")[:200]
                if not h or h in seen or engine.is_official(h):
                    continue
                seen.add(h)
                why = _imitates(h, title)
                if not why and field == "page.title":
                    b = next((b for b in g if re.search(rf"\b{b}\b", title.lower()) and not _weak(b, h, title)), None)
                    why = b and re.search(r"log ?in|sign ?in|verify|account|secure|bank|portal|payment|parcel|delivery|refund", title, re.I) and f"Page title uses the name '{b}' but the site is not official"
                if why:
                    out.append(site_row(h, why, iso((r.get("task") or {}).get("time", "")), p.get("url", ""), f"{why}. Page title: {title or 'none'}", grade(h, title)))
    return out


PER_KEYWORD = {
    "gnews": lambda q: gn(q + " when:30d")[:25],
    "bingnews": bing_news,
    "bluesky": bluesky,
    "reddit": lambda q: site_search(q, "reddit.com", span="1y"),
    "telegram": lambda q: site_search(q, "t.me", span="1y"),
    "facebook": lambda q: site_search(q, "facebook.com", "instagram.com"),
}
ONCE = {
    "police": lambda: gn("site:police.gov.sg scam when:60d")[:40] + gn("site:scamshield.gov.sg when:60d")[:20],
    "hwz": lambda: [r for f in ("-", "eat-drink-man-woman.16", "money-mind.210") for r in rss(f"https://forums.hardwarezone.com.sg/forums/{f}/index.rss") if RELEVANT.search(r["title"])]
        + gn("site:hardwarezone.com.sg scam when:90d")[:40],
    "cna": lambda: [r for f in ("10416", "6511") for r in rss(f"https://www.channelnewsasia.com/api/v1/rss-outbound-feed?_format=xml&category={f}") if RELEVANT.search(r["title"] + r["snippet"])],
}


def triage(r, source):
    if r.get("target"):
        return {"priority": "high" if "Pretends" in r["site"] else r["priority"], "types": ["Phishing"], "indicators": {"domain": [r["target"]]}, "kind": "site"}
    text = f"{r['title']}. {r['snippet']}"
    if not RELEVANT.search(text):
        return None
    if source in ("bingnews", "bluesky", "gnews") and not SG.search(text + " " + r["site"]):
        return None
    a = engine.assess(text)
    pr = "high" if HIGH.search(text) else "medium" if re.search(r"scam|phish|fraud", text, re.I) else "low"
    ind = {k: v for k, v in a["indicators"].items() if k in ("phone", "wallet", "telegram", "domain")}
    return {"kind": "news" if source in ("gnews", "bingnews", "police", "cna") else "post", "priority": pr, "types": [t["name"] for t in a["types"][:2]], "indicators": ind}


class Scanner:
    def __init__(self, vault, feeds):
        self.vault, self.lock = vault, threading.Lock()
        ONCE["feeds"], ONCE["urlscan"] = lambda: hunt_feeds(feeds), hunt_urlscan
        self.state = {"running": False, "done": 0, "total": 0, "log": [], "found": 0, "new": 0, "started": None, "finished": None, "health": {}}
        self.stop = threading.Event()

    def log(self, msg, bad=False):
        self.state["log"] = (self.state["log"] + [{"t": now()[11:], "m": msg, "bad": bad}])[-300:]

    def start(self, keywords, sources, by):
        with self.lock:
            if self.state["running"]:
                return False
            self.stop.clear()
            jobs = [(s, None) for s in sources if s in ONCE] + [(s, k) for s in sources if s in PER_KEYWORD for k in keywords]
            self.state = {"running": True, "done": 0, "total": len(jobs), "log": [], "found": 0, "new": 0, "started": now(), "finished": None, "health": {s: "waiting" for s in sources}}
        threading.Thread(target=self._run, args=(jobs, by), daemon=True).start()
        return True

    def _run(self, jobs, by):
        by_source = {}
        for s, k in jobs:
            by_source.setdefault(s, []).append(k)
        self.log(f"Scan started: {len(by_source)} sources, {len(jobs)} searches")
        ts = [threading.Thread(target=self._source, args=(s, ks, by), daemon=True) for s, ks in by_source.items()]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.state.update(running=False, finished=now())
        self.log(f"{'Stopped' if self.stop.is_set() else 'Finished'}: {self.state['found']} relevant, {self.state['new']} new")
        self.vault.log(by, "osint.scan", f"{self.state['found']} relevant, {self.state['new']} new")

    def _source(self, s, keywords, by):
        """One worker per source, with a pause between requests so no site is hammered."""
        fails = hits = 0
        for i, k in enumerate(keywords):
            if self.stop.is_set() or not self.vault.key:
                break
            try:
                rows = ONCE[s]() if k is None else PER_KEYWORD[s](k)
                n = self._store(rows, s, k or "")
                hits += n
                fails = 0
                self.log(f"{SOURCES[s]}: {n} relevant of {len(rows)}" + (f" for “{k}”" if k else ""))
            except net.NetError as e:
                fails += 1
                self.log(f"{SOURCES[s]}: {e}", True)
            except Exception as e:
                fails += 1
                self.log(f"{SOURCES[s]}: unexpected reply ({type(e).__name__})", True)
            self.state["done"] += 1
            if fails >= 2:
                self.state["done"] += len(keywords) - i - 1
                self.log(f"{SOURCES[s]}: skipped for the rest of this scan after repeated errors", True)
                break
            if i + 1 < len(keywords):
                self.stop.wait(1.2)
        self.state["health"][s] = "blocked or offline" if fails else f"{hits} relevant"

    def _store(self, rows, source, keyword):
        n = 0
        for r in rows:
            if not r["url"].startswith(("https://", "http://")) or not r["title"]:
                continue
            t = triage(r, source)
            if not t:
                continue
            n += 1
            key = "site:" + r["target"] if r.get("target") else re.sub(r"\W+", "", re.sub(r"\s+-\s+[^-]+$", "", r["title"]).lower())[:120] or r["url"]
            id_ = hashlib.sha256(key.encode()).hexdigest()[:20]
            with self.vault.lock:
                if not self.vault.key:
                    return n
                self.state["found"] += 1
                if not self.vault.get("osint", id_):
                    self.state["new"] += 1
                    self.vault.put("osint", id_, {"id": id_, "title": r["title"][:300], "url": r["url"], "snippet": r["snippet"], "date": r["date"], "site": r["site"],
                                                  "source": source, "keyword": keyword, "found": now(), "state": "new", **t})
        return n
