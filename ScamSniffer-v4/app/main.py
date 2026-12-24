"""Scam Sniffer v4: local web server and API. Listens on this PC only (127.0.0.1)."""
import base64, csv, datetime as dt, hashlib, html, http.server, io, json, os, re, secrets, shutil, sys, threading, time, traceback, urllib.parse, urllib.request, webbrowser
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import content, engine, forensics, net, osint, reporting, tools
from vault import ROLES, CryptoError, UserError, Vault, now, open_bundle, seal_bundle

VERSION = "4.2"
DATA = Path(os.environ.get("SCAMSNIFFER_DATA") or HERE.parent / "data")
RANK = {"viewer": 0, "volunteer": 1, "lead": 2, "admin": 3}
STATUSES = ["new", "ready", "reported", "removed", "dismissed"]
OLD_STATUS = {"reviewing": "new", "advised": "dismissed", "closed": "removed"}  # from 4.0
KINDS = {"phone", "domain", "email", "bank", "wallet", "telegram", "uen", "ip"}
CHANNELS = ["", "Website", "Facebook", "Instagram", "Telegram", "WhatsApp", "TikTok", "X", "YouTube", "Carousell", "Other marketplace", "Online advertisement", "Forum / Reddit", "LinkedIn / job site", "Threads", "App store", "SMS", "Phone call", "E-mail", "Game / chat app", "Other"]
SESSIONS, ROUTES = {}, {}
VAULT = SCAN = FEEDS = None
LAST = {"tick": 0}


def route(path, role=None):
    def deco(fn):
        ROUTES[path] = (fn, role)
        return fn
    return deco


def need(cond, msg="You do not have permission for that.", status=403):
    if not cond:
        raise UserError(msg, status)


def S(v, n=200):
    return str(v if v is not None else "").strip()[:n]


def settings():
    d = {"org": "Cyber Guardian volunteers", "idle": 20, "form_name": content.FORM["name"], "form_url": content.FORM["url"], "group_name": "Volunteer group", "group_url": "", "keys": {}, "monitor": 0, "keywords": osint.KEYWORDS["Scam reports"][:5], "sources": osint.DEFAULT_SOURCES, "last_monitor": ""}
    d.update(VAULT.get("settings", "main") or {})
    if re.search(r"i-?witness", d["form_url"], re.I):  # the default before 4.2
        d["form_name"], d["form_url"] = content.FORM["name"], content.FORM["url"]
    return d


def names():
    return {u["id"]: u["display"] for u in VAULT.users()}


# ── Registry of scam numbers, sites, accounts ─────────────────────────────────
def norm_ind(kind, value):
    v = S(value, 300)
    if kind not in KINDS:
        raise UserError("Unknown kind of entry.")
    try:
        if kind == "phone":
            v = engine.inspect_phone(v)["number"]
        elif kind == "domain":
            v = engine.clean_host(urllib.parse.urlsplit(engine.normalise(v) if "://" in engine.normalise(v) else "//" + engine.normalise(v)).hostname or "")
            if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", v):
                raise ValueError
        elif kind == "email":
            v = v.lower()
            if not re.fullmatch(r"\S+@\S+\.\S+", v):
                raise ValueError
        elif kind == "bank":
            v = re.sub(r"\D", "", v)
            if not 7 <= len(v) <= 16:
                raise ValueError
        elif kind == "telegram":
            v = "@" + re.sub(r"^(?:https?://)?(?:t\.me/)?@?", "", v.lower()).split("/")[0]
            if len(v) < 4:
                raise ValueError
        elif kind == "uen":
            v = v.upper()
    except ValueError:
        raise UserError(f"“{S(value, 60)}” is not a valid {kind}.")
    if not v:
        raise UserError("Enter a value.")
    return v


def ind_id(kind, v):
    return hashlib.sha256(f"{kind}|{v}".encode()).hexdigest()[:20]


def lookup(kind, value):
    r = VAULT.get("ind", ind_id(kind, value))
    if not r and kind == "domain":
        p = value.split(".")
        for i in range(1, len(p) - 1):
            r = r or VAULT.get("ind", ind_id(kind, ".".join(p[i:])))
    return r if r and r["status"] != "cleared" else None


def save_ind(user, kind, value, status="suspected", type_="", label="", case=""):
    v = norm_ind(kind, value)
    need(status in ("suspected", "confirmed", "cleared"), "Unknown status.", 400)
    if kind == "domain" and status != "cleared" and (engine.is_official(v) or v in engine.FREE_HOSTS | engine.SHORTENERS):
        raise UserError(f"{v} is a genuine shared or official site. Adding it would flag innocent messages.")
    id_ = ind_id(kind, v)
    r = VAULT.get("ind", id_) or {"id": id_, "kind": kind, "value": v, "created": now(), "by": user["id"], "cases": [], "status": status, "type": "", "label": ""}
    r = json.loads(json.dumps(r))
    if RANK[user["role"]] >= 2 or r["by"] == user["id"]:
        if status == "confirmed":
            need(RANK[user["role"]] >= 2, "Only a team lead or administrator can confirm an entry.")
        r["status"] = status
    r["type"] = type_ if type_ in engine.TYPES else r["type"]
    r["label"] = S(label) or r["label"]
    r["updated"] = now()
    if case and case not in r["cases"]:
        r["cases"].append(case)
    VAULT.put("ind", id_, r)
    return r


# ── Analysis pipeline ─────────────────────────────────────────────────────────
def analyse(text, extra=(), online=False, visit=False, sender=""):
    res = engine.assess(text, lookup, sender) if text.strip() else engine.finish(
        {"findings": [], "indicators": {}, "links": [], "matches": [], "quoted": [], "personal": {}, "sender": sender, "chars": 0})
    res["findings"] += list(extra)
    for l in res["links"]:
        hit = FEEDS.match(l["host"])
        if hit and not online:
            res["findings"].append({"weight": .9, "types": ["phishing"], "title": "Listed in a public phishing feed", "why": "Reported as phishing by the security community.", "evidence": engine.defang(l["host"]), "source": "feed"})
    res["online"] = []
    if online:
        hosts = {}
        for l in res["links"]:
            if not l["official"] and l["host"] not in ("t.me", "wa.me", "api.whatsapp.com"):
                hosts.setdefault(l["host"], l["url"])
        keys = settings()["keys"]
        with net.cf.ThreadPoolExecutor(4) as pool:
            for r in pool.map(lambda h: net.recon(h[0], FEEDS, keys, visit, h[1]), list(hosts.items())[:5]):
                res["online"].append(r)
                res["findings"] += [{**f, "source": "online"} for f in r["findings"]]
        res["skipped"] = max(0, len(hosts) - 5)
    engine.finish(res)
    rel = [c for c in visible_cases(CTX.user) if any(set(v) & set(c["assessment"].get("indicators", {}).get(k, [])) for k, v in res["indicators"].items())] if getattr(CTX, "user", None) and RANK[CTX.user["role"]] else []
    res["related"] = [{"id": c["id"], "ref": c["ref"], "title": c["title"]} for c in rel[:8]]
    res["at"] = now()
    return res


CTX = threading.local()


@route("analyse", "viewer")
def r_analyse(u, b):
    t = str(b.get("text") or "")
    need(t.strip(), "Paste a message, link, number or e-mail first.", 400)
    need(len(t) <= 60_000, "That is too long. Paste up to 60,000 characters.", 400)
    if re.match(r"(?is)\s*(?:[\w-]+:[^\n]*\n(?:[ \t][^\n]*\n)*){3,}", t) and re.search(r"(?im)^(?:received|return-path|authentication-results|message-id):", t):
        return email_result(t, b)
    return {"result": analyse(t, online=bool(b.get("online")), visit=bool(b.get("visit"))), "text": t}


def email_result(raw, b):
    try:
        e = tools.inspect_email(raw)
    except ValueError as x:
        raise UserError(str(x))
    text = f"{e['subject']}\n{e['body']}".strip()
    return {"result": analyse(text, e.pop("findings"), bool(b.get("online")), bool(b.get("visit")), e["from"]), "text": text, "email": e}


@route("file", "viewer")
def r_file(u, b):
    name, data = S(b.get("name"), 200), b["_raw"]
    need(data, "The file is empty.", 400)
    if name.lower().endswith(".eml"):
        return email_result(data, b)
    f = tools.inspect_file(name, data)
    return {"result": analyse(f["text"], f.pop("findings")), "text": f.pop("text"), "file": f}


@route("ocr", "viewer")
def r_ocr(u, b):
    try:
        return tools.ocr(b["_raw"], DATA / "tmp")
    except ValueError as e:
        raise UserError(str(e))


@route("batch", "viewer")
def r_batch(u, b):
    raw = str(b.get("csv") or "").lstrip("\ufeff")
    rows = []
    head = next(csv.reader(io.StringIO(raw)), [])
    col = next((i for i, h in enumerate(head) if h.strip().lower() in ("text", "message", "content", "url", "link")), None)
    try:
        rows = [r[col] for r in list(csv.reader(io.StringIO(raw)))[1:] if len(r) > col] if col is not None else raw.splitlines()
    except csv.Error:
        raise UserError("That CSV file could not be read.")
    rows = [r for r in rows if r.strip()]
    need(rows, "Nothing to check. Put one message per line, or a CSV with a 'text' column.", 400)
    need(len(rows) <= 500, "Up to 500 rows at a time.", 400)
    out = []
    for i, t in enumerate(rows, 1):
        a = analyse(t[:20_000])
        out.append({"n": i, "text": t[:400], "score": a["score"], "level": a["level"], "label": a["label"], "type": a["types"][0]["name"] if a["types"] else "",
                    "reasons": "; ".join(f["title"] for f in a["findings"][:3]), "indicators": ", ".join(v for vs in a["indicators"].values() for v in vs)[:300]})
    return {"rows": out}


# ── Single-purpose tools ──────────────────────────────────────────────────────
@route("tool", "viewer")
def r_tool(u, b):
    k, v = b.get("tool"), S(b.get("value"), 60_000)
    need(v, "Enter something to check first.", 400)
    try:
        if k == "phone":
            r = engine.inspect_phone(v)
            return {**r, "registry": lookup("phone", r["number"])}
        if k == "wallet":
            return {**engine.inspect_wallet(v), "registry": lookup("wallet", v)}
        if k == "redact":
            t, n = engine.redact(v)
            return {"text": t, "counts": n}
        if k == "defang":
            return {"text": engine.defang(v)}
        if k == "lookalike":
            urls = engine.find_urls(engine.normalise(v))
            return tools.hunt(urls[0]["host"] if urls else v, FEEDS)
        if k in ("domain", "trace"):
            urls = engine.find_urls(engine.normalise(v))
            need(urls, "Enter a website address such as example.com", 400)
            x = urls[0]
            offline = engine.inspect_url(x["url"], x["had_scheme"])
            r = net.recon(x["host"], FEEDS, settings()["keys"], bool(b.get("visit")) or k == "trace", x["url"] if x["had_scheme"] or "/" in v else None)
            VAULT.log(u["username"], "lookup", x["host"])
            return engine.finish({**r, "findings": offline["findings"] + r["findings"], "domain": offline["domain"], "registry": lookup("domain", x["host"])})
    except ValueError as e:
        raise UserError(str(e) or "That could not be read.")
    raise UserError("Unknown tool.")


@route("forensic", "viewer")
def r_forensic(u, b):
    k, v = b.get("tool"), S(b.get("value"), 60_000)
    need(v, "Enter something to check first.", 400)
    try:
        if k == "ip":
            urls = [] if re.fullmatch(r"[0-9a-fA-F.:]+", v) else engine.find_urls(engine.normalise(v))
            ip = next(iter(net.public_ips(urls[0]["host"])), None) if urls else v
            need(ip, "That site does not resolve to an address right now.", 400)
            return forensics.ip_info(ip)
        if k == "archive":
            return {"snapshot": forensics.wayback(v), "url": v}
        if k == "telegram":
            r = forensics.telegram(v)
            a = analyse("\n".join([r["title"], r["about"], *[p["text"] for p in r["posts"]]])[:50_000])
            VAULT.log(u["username"], "lookup", "telegram " + r["name"])
            return {**r, "result": a, "registry": lookup("telegram", r["name"].lower())}
        if k == "page":
            urls = engine.find_urls(engine.normalise(v))
            need(urls, "Enter a full web address.", 400)
            p = net.visit(urls[0]["url"], keep=True)
            body = p.pop("_body", None)
            need(body is not None, "The page could not be read: " + str(p["chain"][-1].get("note") or "no content"), 400)
            VAULT.log(u["username"], "lookup", urls[0]["host"])
            return {"final": p["final"], "chain": p["chain"], "title": (p.get("page") or {}).get("title"), "headers": [h for h in p.pop("_headers") if h[0].lower() in ("server", "x-powered-by", "last-modified", "date", "content-type", "set-cookie")], **forensics.page_intel(p["final"], body)}
        if k == "decode":
            return forensics.decode(v)
        if k == "compare":
            return {"score": forensics.similarity(v, S(b.get("other"), 60_000))}
        if k == "similar":
            need(RANK[u["role"]] >= 1)
            rows = [(forensics.similarity(v, c["text"]), c) for c in visible_cases(u)]
            return {"rows": [{"id": c["id"], "ref": c["ref"], "title": c["title"], "score": s} for s, c in sorted(rows, key=lambda x: -x[0])[:15] if s >= 30]}
        if k == "verify":
            need(RANK[u["role"]] >= 1)
            hits = [{"id": c["id"], "ref": c["ref"], "name": e["name"], "at": e["at"], "by": e["by"], "how": "exact" if e["sha256"] == v else "looks alike"} for c in visible_cases(u) for e in c["evidence"]
                    if e["sha256"] == v or (e.get("dhash") and b.get("dhash") and forensics.hamming(e["dhash"], b["dhash"]) <= 6)]
            return {"rows": hits[:20]}
    except (ValueError, net.NetError) as e:
        raise UserError(str(e)[:300] or "That could not be read.")
    raise UserError("Unknown tool.")


# ── Cases ─────────────────────────────────────────────────────────────────────
def can_see(u, c):
    return RANK[u["role"]] >= 2 or (RANK[u["role"]] == 1 and u["id"] in (c["created_by"], c["owner"]))


def visible_cases(u):
    return [c for c in VAULT.all("case").values() if can_see(u, c)]


def upgrade_cases():
    """Bring cases saved by 4.0 to the 4.1 shape. Victim details move to "private": shown on screen, never reported or shared."""
    old = [c for c in VAULT.all("case").values() if "reports" not in c]
    if not old:
        return
    VAULT.backup("before-4.1")
    with VAULT.bulk():
        for c in json.loads(json.dumps(old)):
            c["private"] = {k: v for k, v in ((k, c.pop(k, "")) for k in ("person", "contact", "loss", "report_no")) if v}
            if c.get("channel") and c["channel"] not in CHANNELS:
                c["private"]["channel"], c["channel"] = c["channel"], "Other"
            c["status"] = OLD_STATUS.get(c["status"], c["status"])
            c["notes"] = [{**n, "old": True} for n in c["notes"]]
            c["evidence"] = [{"file": "", "source": "", "dhash": "", **e} for e in c["evidence"]]
            c = {"link": "", "account": "", "seen": "", "summary": "", **c, "reports": []}
            c["history"].append({"at": now(), "by": "Scam Sniffer", "text": "Upgraded from version 4.0"})
            VAULT.put("case", c["id"], c)
    VAULT.log("system", "upgrade", f"{len(old)} cases from version 4.0")


def case_for(u, id_):
    c = VAULT.get("case", S(id_, 40))
    need(c and can_see(u, c), "Case not found.", 404)
    return json.loads(json.dumps(c))


def slim(a):
    a = a if isinstance(a, dict) else {}
    return {k: a.get(k) for k in ("score", "level", "label", "types", "findings", "indicators", "matches", "at", "sender") if a.get(k) is not None}


def case_fields(c, b):
    for k, n in (("title", 160), ("link", 2000), ("account", 200), ("seen", 16), ("summary", 5000), ("text", 60_000), ("followup", 10)):
        if k in b:
            c[k] = S(b[k], n)
    if "channel" in b:
        c["channel"] = b["channel"] if b["channel"] in CHANNELS else "Other"
    if "status" in b:
        st = OLD_STATUS.get(b["status"], b["status"])
        need(st in STATUSES, "Unknown status.", 400)
        c["status"] = st
    if "nature" in b:
        need(b["nature"] in ["", *content.NATURES], "Unknown kind of report.", 400)
        c["nature"] = b["nature"]
    if c.get("seen"):
        need(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d", c["seen"]), "Pick a valid date and time seen.", 400)
    if "type" in b:
        c["type"] = b["type"] if b["type"] in engine.TYPES else ""
    if c.get("followup"):
        need(re.fullmatch(r"\d{4}-\d\d-\d\d", c["followup"]), "Pick a valid follow-up date.", 400)


@route("cases", "volunteer")
def r_cases(u, b):
    n = names()
    keep = ("id", "ref", "title", "status", "type", "channel", "link", "account", "created", "updated", "owner", "followup")
    q = S(b.get("q")).lower()
    rows = [{**{k: c.get(k) for k in keep}, "owner_name": n.get(c["owner"], "former member"), "score": c["assessment"].get("score", 0), "level": c["assessment"].get("level", "none"), "missing": reporting.missing(c), "sent": sorted({r["to"] for r in c.get("reports", [])}), "files": len(c["evidence"])}
            for c in visible_cases(u) if not q or q in json.dumps(c, ensure_ascii=False).lower()]
    return {"cases": sorted(rows, key=lambda c: c["updated"], reverse=True)}


@route("case/create", "volunteer")
def r_case_create(u, b):
    with VAULT.lock:
        year = dt.date.today().year
        last = max([int(c["ref"].rsplit("-", 1)[1]) for c in VAULT.all("case").values() if c["ref"].startswith(f"SS-{year}-")] or [0])
        c = {"id": secrets.token_hex(8), "ref": f"SS-{year}-{last + 1:04d}", "created": now(), "updated": now(), "created_by": u["id"], "owner": u["id"], "title": "", "status": "new",
             "type": "", "channel": "", "link": "", "account": "", "seen": now()[:16], "summary": "", "text": "", "followup": "", "assessment": slim(b.get("assessment")),
             "notes": [], "evidence": [], "reports": [], "history": [{"at": now(), "by": u["display"], "text": "Finding recorded"}]}
        case_fields(c, b)
        # The assessment is recomputed here when possible, so a saved case never relies on the browser alone.
        probe = "\n".join(x for x in (c["text"], c["link"] if c["link"] not in c["text"] else "", f"Telegram {c['account']}" if c["account"].startswith("@") else "") if x)
        if probe:
            fresh = analyse(probe, [f for f in (b.get("assessment") or {}).get("findings", []) if isinstance(f, dict) and f.get("source") in ("online", "file", "email") and isinstance(f.get("weight"), (int, float)) and 0 <= f["weight"] <= 1 and isinstance(f.get("types"), list)][:40])
            c["assessment"] = slim(fresh)
        c["type"] = c["type"] or next((t["key"] for t in c["assessment"].get("types") or []), "")
        if not c["link"]:
            c["link"] = next((l["url"] for l in fresh["links"] if not l["official"]), "") if probe else ""
        if not c["account"]:
            c["account"] = next(iter((c["assessment"].get("indicators") or {}).get("telegram", [])), "")
        c["title"] = c["title"] or (engine.TYPES.get(c["type"]) or "Suspicious content") + (f": {(urllib.parse.urlsplit(c['link']).hostname or c['link'])[:80]}" if c["channel"] == "Website" and c["link"] else f" on {c['channel']}" if c["channel"] else "")
        VAULT.put("case", c["id"], c)
        n = 0
        if b.get("register"):
            for kind, values in (c["assessment"].get("indicators") or {}).items():
                for v in values:
                    try:
                        save_ind(u, kind, v, (lookup(kind, v) or {}).get("status", "suspected") if RANK[u["role"]] >= 2 else "suspected", c["type"], "", c["id"])
                        n += 1
                    except UserError:
                        pass
        p = active_patrol(u)
        if p:
            p["findings"].append(c["id"])
            VAULT.put("patrol", p["id"], p)
        VAULT.log(u["username"], "finding.create", c["ref"])
    return {"id": c["id"], "ref": c["ref"], "registered": n}


@route("case/get", "volunteer")
def r_case_get(u, b):
    c = case_for(u, b.get("id"))
    n = names()
    ind = c["assessment"].get("indicators") or {}
    rel = [{"id": o["id"], "ref": o["ref"], "title": o["title"]} for o in visible_cases(u) if o["id"] != c["id"] and any(set(v) & set((o["assessment"].get("indicators") or {}).get(k, [])) for k, v in ind.items())]
    known = {r["id"] for r in rel}
    for o in visible_cases(u):
        if o["id"] == c["id"] or o["id"] in known:
            continue
        s = forensics.similarity(c["text"], o["text"])
        if any(forensics.hamming(x.get("dhash"), y.get("dhash")) <= 6 for x in c["evidence"] for y in o["evidence"] if x.get("dhash") and y.get("dhash")):
            rel.append({"id": o["id"], "ref": o["ref"], "title": o["title"], "why": "similar picture"})
        elif s >= 60:
            rel.append({"id": o["id"], "ref": o["ref"], "title": o["title"], "why": f"{s}% same wording"})
    return {"case": c, "missing": reporting.missing(c), "owner_name": n.get(c["owner"], "former member"), "related": rel[:10], "people": [{"id": x["id"], "name": x["display"]} for x in VAULT.users() if x["active"] and x["role"] != "viewer"]}


@route("case/update", "volunteer")
def r_case_update(u, b):
    with VAULT.lock:
        c = case_for(u, b.get("id"))
        old = dict(c)
        case_fields(c, b)
        if "owner" in b and b["owner"] != c["owner"]:
            need(RANK[u["role"]] >= 2, "Only a team lead or administrator can reassign cases.")
            t = VAULT.user(S(b["owner"], 40))
            need(t["active"] and t["role"] != "viewer", "That person cannot own cases.", 400)
            c["owner"] = t["id"]
        ch = [k for k in ("title", "status", "type", "channel", "link", "account", "seen", "summary", "followup", "owner", "text", "nature") if c.get(k) != old.get(k)]
        if ch:
            what = ", ".join(f"status → {c['status']}" if k == "status" else f"assigned to {names().get(c['owner'])}" if k == "owner" else f"{k.replace('_', ' ')} updated" for k in ch)
            c["history"].append({"at": now(), "by": u["display"], "text": what})
            c["updated"] = now()
            VAULT.put("case", c["id"], c)
            VAULT.log(u["username"], "case.update", f"{c['ref']}: {', '.join(ch)}")
    return {"ok": True}


@route("case/note", "volunteer")
def r_case_note(u, b):
    with VAULT.lock:
        c = case_for(u, b.get("id"))
        t = S(b.get("text"), 5000)
        need(t, "Write a note first.", 400)
        c["notes"].append({"at": now(), "by": u["display"], "text": t})
        c["updated"] = now()
        VAULT.put("case", c["id"], c)
    return {"ok": True}


# ── Evidence files ────────────────────────────────────────────────────────────
def attach(u, c, name, data, dhash="", source=""):
    """Encrypt a file into the finding. Its fingerprint proves later that it was not changed."""
    need(data, "The file is empty.", 400)
    need(len(data) <= 25_000_000, "Files up to 25 MB can be stored. Trim the recording, or keep it elsewhere.", 400)
    need(len(c["evidence"]) < 40, "A finding can hold up to 40 files.", 400)
    digest = hashlib.sha256(data).hexdigest()
    same = next((e for e in c["evidence"] if e["sha256"] == digest and e.get("file")), None)
    if same:
        return same
    e = {"at": now(), "by": u["display"], "name": re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", S(name, 120)) or "file", "size": len(data), "sha256": digest, "file": secrets.token_hex(10), "source": source,
         "dhash": dhash if re.fullmatch(r"[0-9a-f]{16}", str(dhash)) else ""}
    VAULT.put_file(e["file"], data)
    c["evidence"].append(e)
    c["history"].append({"at": now(), "by": u["display"], "text": f"Evidence added: {e['name']} ({digest[:12]}…)"})
    c["updated"] = now()
    return e


@route("evidence/add", "volunteer")
def r_evidence_add(u, b):
    with VAULT.lock:
        c = case_for(u, b.get("id"))
        e = attach(u, c, b.get("name"), b["_raw"], b.get("dhash", ""), S(b.get("source"), 200))
        VAULT.put("case", c["id"], c)
    return {"file": e["file"]}


@route("evidence/get", "volunteer")
def r_evidence_get(u, b):
    c = case_for(u, b.get("id"))
    e = next((e for e in c["evidence"] if e.get("file") and e["file"] == b.get("file")), None)
    data = VAULT.get_file(e["file"]) if e else None
    need(data is not None, "That file is not stored in this copy.", 404)
    return {"name": e["name"], "b64": base64.b64encode(data).decode(), "intact": hashlib.sha256(data).hexdigest() == e["sha256"]}


@route("evidence/delete", "volunteer")
def r_evidence_delete(u, b):
    with VAULT.lock:
        c = case_for(u, b.get("id"))
        e = next((e for e in c["evidence"] if e.get("file") and e["file"] == b.get("file")), None)
        need(e, "File not found.", 404)
        c["evidence"].remove(e)
        c["history"].append({"at": now(), "by": u["display"], "text": f"Evidence removed: {e['name']} ({e['sha256'][:12]}…)"})
        VAULT.put("case", c["id"], c)
        VAULT.drop_file(e["file"])
        VAULT.log(u["username"], "evidence.delete", f"{c['ref']} {e['name']}")
    return {"ok": True}


@route("capture", "volunteer")
def r_capture(u, b):
    urls = engine.find_urls(engine.normalise(S(b.get("url"), 2000)))
    need(urls, "Enter a full web address.", 400)
    if b.get("id"):
        case_for(u, b["id"])
    try:
        cap = forensics.capture(urls[0]["url"], DATA / "tmp")
    except net.NetError as e:
        raise UserError(f"The page could not be captured: {e}")
    id_ = b.get("id")
    if not id_:
        text = "\n".join(x for x in (urls[0]["url"], (cap["page"] or {}).get("title"), (cap["page"] or {}).get("text")) if x)
        id_ = r_case_create(u, {"text": text, "channel": "Website", "link": urls[0]["url"], "assessment": {"findings": [{**f, "source": "online"} for f in cap["findings"]]}})["id"]
    with VAULT.lock:
        c = case_for(u, id_)
        stamp = cap["record"]["captured_singapore"].replace(":", "").replace("-", "").replace(" ", "-")
        for name, data in cap["files"]:
            attach(u, c, f"{stamp}-{name}", data, source="Captured from " + cap["record"]["final_url"][:1500])
        VAULT.put("case", c["id"], c)
        VAULT.log(u["username"], "capture", f"{c['ref']} {urls[0]['host']}")
    return {"id": id_, "errors": cap["errors"], "record": cap["record"]}


# ── Patrols: a record of what was searched, where and when ────────────────────
def active_patrol(u):
    return next((json.loads(json.dumps(p)) for p in VAULT.all("patrol").values() if p["by"] == u["id"] and not p["end"]), None)


@route("patrol", "volunteer")
def r_patrol(u, b):
    with VAULT.lock:
        p, do = active_patrol(u), b.get("do")
        if do == "start" and not p:
            p = {"id": secrets.token_hex(8), "by": u["id"], "start": now(), "end": "", "searches": [], "findings": []}
        elif do == "search" and p:
            need(len(p["searches"]) < 1000, "This patrol is very long. End it and start another.", 400)
            p["searches"].append({"at": now(), "where": S(b.get("where"), 60), "q": S(b.get("q"), 200)})
        elif do == "stop" and p:
            p["end"] = now()
            p["note"] = S(b.get("note"), 1000)
        if do in ("start", "stop") and p:
            VAULT.log(u["username"], "patrol." + do, "")
        if do and p:
            VAULT.put("patrol", p["id"], p)
    n = names()
    seen = [x for x in VAULT.all("patrol").values() if x["end"] and (x["by"] == u["id"] or RANK[u["role"]] >= 2)]
    row = lambda x: {**x, "name": n.get(x["by"], "former member"), "refs": [c["ref"] for i in x["findings"] if (c := VAULT.get("case", i))], "text": reporting.patrol_text(x, n.get(x["by"], ""), [c for i in x["findings"] if (c := VAULT.get("case", i))])}
    return {"active": row(p) if p and not p["end"] else None, "ended": row(p) if p and p["end"] else None, "past": [row(x) for x in sorted(seen, key=lambda x: x["start"], reverse=True)[:60]]}


# ── Reports to the volunteer group and the police form ────────────────────────
@route("report/build", "volunteer")
def r_report_build(u, b):
    ids = list(dict.fromkeys(b.get("ids") or []))[:30]
    need(ids, "Choose at least one finding.", 400)
    cs = [case_for(u, i) for i in ids]
    s = settings()
    return {"group": reporting.group_text(cs, u["display"] if b.get("name", True) else "", s["org"]), "form": reporting.form_fields(cs), "group_name": s["group_name"], "group_url": s["group_url"], "form_name": s["form_name"], "form_url": s["form_url"],
            "items": [{"id": c["id"], "ref": c["ref"], "title": c["title"], "missing": reporting.missing(c), "link": c["link"], "answers": reporting.guardian_form(c), "files": [{k: e.get(k) for k in ("name", "size", "file", "source", "at")} for e in c["evidence"] if e.get("file")], "reports": c.get("reports", []),
                       "platform": reporting.platform_route(c)} for c in cs], "guardian": reporting.is_guardian_form(s["form_url"]), "natures": content.NATURES}


@route("report/sent", "volunteer")
def r_report_sent(u, b):
    to = b.get("to")
    need(to in ("group", "spf", "platform"), "Unknown destination.", 400)
    ref = S(b.get("ref"), 100)
    with VAULT.lock:
        cs = [case_for(u, i) for i in list(dict.fromkeys(b.get("ids") or []))[:30]]
        for c in cs:
            c.setdefault("reports", []).append({"at": now(), "by": u["display"], "to": to, "ref": ref})
            c["history"].append({"at": now(), "by": u["display"], "text": f"Marked as reported to {reporting.TO[to]}" + (f", reference {ref}" if ref else "")})
            if to == "spf" and c["status"] in ("new", "ready"):
                c["status"] = "reported"
            c["updated"] = now()
            VAULT.put("case", c["id"], c)
        VAULT.log(u["username"], "report." + to, ", ".join(c["ref"] for c in cs) + (f" ref {ref}" if ref else ""))
    return {"ok": True}


@route("report/pack", "volunteer")
def r_report_pack(u, b):
    cs = [case_for(u, i) for i in list(dict.fromkeys(b.get("ids") or []))[:30]]
    need(cs, "Choose at least one finding.", 400)
    raw = reporting.pack(cs, u["display"], settings()["org"], VAULT.get_file)
    VAULT.log(u["username"], "report.pack", ", ".join(c["ref"] for c in cs))
    return {"name": (cs[0]["ref"] if len(cs) == 1 else f"findings-{dt.date.today()}") + ".zip", "b64": base64.b64encode(raw).decode()}


@route("report/summary", "volunteer")
def r_report_summary(u, b):
    days = max(1, min(366, int(b.get("days") or 7)))
    since = (dt.datetime.now() - dt.timedelta(days=days)).isoformat(timespec="seconds")
    ps = [p for p in VAULT.all("patrol").values() if p["start"] >= since and (p["by"] == u["id"] or RANK[u["role"]] >= 2)]
    return {"text": reporting.summary_text([c for c in visible_cases(u) if c["created"] >= since], [c for c in visible_cases(u) if any(r["to"] == "spf" and r["at"] >= since for r in c.get("reports", []))], ps, days, settings()["org"], u["display"] if RANK[u["role"]] < 2 else "")}


@route("case/delete", "admin")
def r_case_delete(u, b):
    c = case_for(u, b.get("id"))
    for e in c["evidence"]:
        if e.get("file"):
            VAULT.drop_file(e["file"])
    VAULT.delete("case", c["id"])
    VAULT.log(u["username"], "finding.delete", c["ref"])
    return {"ok": True}


def to_csv(head, rows):
    f = io.StringIO()
    w = csv.writer(f)
    w.writerow(head)
    # A leading apostrophe stops spreadsheet programs from running text as a formula.
    w.writerows([["'" + str(x) if str(x)[:1] in ("=", "+", "-", "@", "\t") else x for x in r] for r in rows])
    return "\ufeff" + f.getvalue()


@route("cases/export", "lead")
def r_cases_export(u, b):
    n = names()
    rows = [[c["ref"], c["created"], c["seen"], c["status"], engine.TYPES.get(c["type"], ""), c["channel"], c["link"], c["account"], c["assessment"].get("score", 0), n.get(c["owner"], ""), *(next((r["at"] for r in c.get("reports", []) if r["to"] == k), "") for k in ("group", "spf")), next((r["ref"] for r in c.get("reports", []) if r["to"] == "spf"), ""), c["title"]] for c in visible_cases(u)]
    VAULT.log(u["username"], "cases.export", f"{len(rows)} cases")
    return {"csv": to_csv(["ref", "created", "seen", "status", "type", "platform", "link", "account", "score", "owner", "sent_to_group", "sent_to_spf", "spf_reference", "title"], rows), "name": "findings.csv"}


@route("bundle/export", "lead")
def r_bundle_export(u, b):
    ids = set(b.get("ids") or [])
    cases = [c for c in visible_cases(u) if not ids or c["id"] in ids] if b.get("cases", True) else []
    room, blobs = 30_000_000, {}
    for e in (e for c in cases for e in c["evidence"] if e.get("file")):
        if e["size"] <= min(room, 5_000_000):
            room -= e["size"]
            blobs[e["file"]] = base64.b64encode(VAULT.get_file(e["file"]) or b"").decode()
    raw = seal_bundle({"v": 2, "files": blobs, "from": settings()["org"], "at": now(), "cases": [{k: v for k, v in c.items() if k != "private"} for c in cases], "ind": list(VAULT.all("ind").values())}, str(b.get("passphrase") or ""))
    VAULT.log(u["username"], "bundle.export", f"{len(cases)} cases, {len(VAULT.all('ind'))} registry entries")
    return {"b64": base64.b64encode(raw).decode(), "name": f"scamsniffer-share-{dt.date.today()}.ssb"}


@route("bundle/import", "lead")
def r_bundle_import(u, b):
    d = open_bundle(b["_raw"], b.get("passphrase"))
    added = updated = regs = 0
    with VAULT.bulk():
        refs = {c["ref"]: c["id"] for c in VAULT.all("case").values()}
        for x in d.get("cases", [])[:20_000]:
            try:
                c = {"id": re.fullmatch(r"[0-9a-f]{16}", x["id"]).group(0), "ref": re.fullmatch(r"SS-\d{4}-\d{4,}(?:-[A-Z0-9]+)?", x["ref"]).group(0), "created": S(x["created"], 19), "updated": S(x["updated"], 19),
                     "created_by": S(x["created_by"], 40), "owner": S(x["owner"], 40), "title": "", "status": "new", "type": "", "channel": "", "link": "", "account": "", "seen": "", "summary": "", "text": "", "followup": "",
                     "reports": [{"at": S(i["at"], 19), "by": S(i["by"]), "to": i["to"], "ref": S(i["ref"], 100)} for i in x.get("reports", []) if i["to"] in reporting.TO],
                     "notes": [{"at": S(i["at"], 19), "by": S(i["by"]), "text": S(i["text"], 5000), **({"old": True} if i.get("old") or "reports" not in x else {})} for i in x["notes"]], "history": [{"at": S(i["at"], 19), "by": S(i["by"]), "text": S(i["text"], 500)} for i in x["history"]],
                     "evidence": [{"at": S(i["at"], 19), "by": S(i["by"]), "name": S(i["name"]), "size": int(i["size"]), "sha256": S(i["sha256"], 64), "source": S(i.get("source"), 2000), "dhash": S(i.get("dhash"), 16), "file": i["file"] if re.fullmatch(r"[0-9a-f]{20}", str(i.get("file"))) else ""} for i in x["evidence"]]}
                case_fields(c, x)
                a = x.get("assessment") or {}
                c["assessment"] = {"score": max(0, min(100, int(a.get("score") or 0))), "level": a.get("level") if a.get("level") in ("high", "medium", "low", "none") else "none", "label": S(a.get("label"), 60), "at": S(a.get("at"), 19),
                                   "types": [{"key": t["key"], "name": engine.TYPES[t["key"]], "score": int(t["score"])} for t in a.get("types") or [] if t.get("key") in engine.TYPES],
                                   "findings": [{"weight": min(1.0, max(0.0, float(f["weight"]))), "types": [t for t in f.get("types", []) if t in engine.TYPES], "title": S(f["title"]), "why": S(f["why"], 500), "evidence": S(f.get("evidence"), 300), "source": S(f.get("source"), 20)} for f in a.get("findings") or []][:80],
                                   "indicators": {k: [S(i, 300) for i in v][:50] for k, v in (a.get("indicators") or {}).items() if k in KINDS}}
            except (KeyError, TypeError, ValueError, AttributeError, UserError):
                continue
            mine = VAULT.get("case", c["id"])
            if mine and mine["updated"] >= c["updated"]:
                continue
            if refs.get(c["ref"], c["id"]) != c["id"]:
                c["ref"] += "-" + c["id"][:3].upper()
            refs[c["ref"]] = c["id"]
            for e in c["evidence"]:
                blob = base64.b64decode((d.get("files") or {}).get(e["file"], "")) if e["file"] else b""
                have = VAULT.get_file(e["file"]) if e["file"] else None
                if have is None and blob and hashlib.sha256(blob).hexdigest() == e["sha256"]:
                    VAULT.put_file(e["file"], blob)
                elif have is None or hashlib.sha256(have).hexdigest() != e["sha256"]:
                    e["file"] = ""  # keep the fingerprint only
            if mine and mine.get("private"):
                c["private"] = mine["private"]
            VAULT.put("case", c["id"], c)
            updated, added = updated + bool(mine), added + (not mine)
        for x in d.get("ind", [])[:200_000]:
            try:
                if not VAULT.get("ind", ind_id(x["kind"], norm_ind(x["kind"], x["value"]))):
                    save_ind(u, x["kind"], x["value"], x["status"], x.get("type", ""), x.get("label", ""))
                    regs += 1
            except (KeyError, TypeError, UserError):
                continue
    VAULT.log(u["username"], "bundle.import", f"{added} new, {updated} updated findings, {regs} registry entries from {S(d.get('from'), 80)}")
    return {"added": added, "updated": updated, "registry": regs}


# ── Registry API ──────────────────────────────────────────────────────────────
@route("registry", "viewer")
def r_registry(u, b):
    q, n = S(b.get("q")).lower(), names()
    rows = [{**r, "by": n.get(r["by"], "former member"), "cases": len(r["cases"])} for r in VAULT.all("ind").values()
            if (not q or q in f"{r['value']} {r['label']} {engine.TYPES.get(r['type'], '')}".lower() or (len(re.sub(r'\D', '', q)) >= 4 and re.sub(r"\D", "", q) in re.sub(r"\D", "", r["value"])))
            and (not b.get("kind") or r["kind"] == b["kind"])]
    rows.sort(key=lambda r: r["updated"], reverse=True)
    return {"rows": rows[:1000], "total": len(rows)}


@route("registry/save", "volunteer")
def r_registry_save(u, b):
    r = save_ind(u, b.get("kind"), b.get("value"), b.get("status") or "suspected", S(b.get("type")), S(b.get("label")))
    VAULT.log(u["username"], "registry.save", f"{r['kind']} {r['value']} ({r['status']})")
    return {"row": r}


@route("registry/delete", "lead")
def r_registry_delete(u, b):
    r = VAULT.get("ind", S(b.get("id"), 40))
    need(r, "Entry not found.", 404)
    VAULT.delete("ind", r["id"])
    VAULT.log(u["username"], "registry.delete", f"{r['kind']} {r['value']}")
    return {"ok": True}


@route("registry/export", "lead")
def r_registry_export(u, b):
    VAULT.log(u["username"], "registry.export", f"{len(VAULT.all('ind'))} entries")
    return {"csv": to_csv(["kind", "value", "status", "type", "label", "created"], [[r["kind"], r["value"], r["status"], r["type"], r["label"], r["created"]] for r in VAULT.all("ind").values()]), "name": "registry.csv"}


@route("registry/import", "lead")
def r_registry_import(u, b):
    ok, bad = 0, []
    try:
        rows = list(csv.DictReader(io.StringIO(str(b.get("csv") or "").lstrip("\ufeff"))))
    except csv.Error:
        raise UserError("That CSV file could not be read.")
    need(rows and {"kind", "value"} <= set(rows[0]), "The first row must have the columns kind, value (and optionally status, type, label).", 400)
    with VAULT.bulk():
        for i, r in enumerate(rows[:50_000], 2):
            try:
                save_ind(u, S(r["kind"]).lower(), S(r["value"], 300).lstrip("'"), S(r.get("status")).lower() or "suspected", S(r.get("type")), S(r.get("label")))
                ok += 1
            except UserError as e:
                bad.append(f"Row {i}: {e}")
    VAULT.log(u["username"], "registry.import", f"{ok} entries")
    return {"imported": ok, "problems": bad[:20], "failed": len(bad)}


# ── OSINT ─────────────────────────────────────────────────────────────────────
@route("osint/meta", "viewer")
def r_osint_meta(u, b):
    s = settings()
    return {"keywords": osint.KEYWORDS, "sources": osint.SOURCES, "dorks": osint.DORKS, "platforms": osint.PLATFORMS, "themes": osint.THEMES, "chosen": s["keywords"], "chosen_sources": s["sources"], "monitor": s["monitor"]}


@route("osint/start", "volunteer")
def r_osint_start(u, b):
    kw = list(dict.fromkeys(S(k, 100) for k in b.get("keywords") or [] if S(k)))[:40]
    src = [s for s in b.get("sources") or [] if s in osint.SOURCES]
    need(src, "Choose at least one source.", 400)
    need(kw or not any(s in osint.PER_KEYWORD for s in src), "Choose at least one keyword.", 400)
    need(SCAN.start(kw, src, u["username"]), "A scan is already running.", 409)
    return {"ok": True}


@route("osint/status", "viewer")
def r_osint_status(u, b):
    return SCAN.state


@route("osint/stop", "volunteer")
def r_osint_stop(u, b):
    SCAN.stop.set()
    return {"ok": True}


@route("osint/results", "viewer")
def r_osint_results(u, b):
    q, st = S(b.get("q")).lower(), b.get("state")
    rows = [r for r in VAULT.all("osint").values() if (not st or r["state"] == st) and (not q or q in f"{r['title']} {r['snippet']} {r['site']}".lower()) and (not b.get("priority") or r["priority"] == b["priority"]) and (not b.get("kind") or r.get("kind", "news") == b["kind"])]
    count = {k: sum(1 for r in VAULT.all("osint").values() if r["state"] == "new" and r.get("kind", "news") == k) for k in ("site", "post", "news")}
    rows.sort(key=lambda r: r["date"] or r["found"], reverse=True)
    if b.get("kind") == "site":
        rows.sort(key=lambda r: ("high", "medium", "low").index(r["priority"]))
    if b.get("csv"):
        need(RANK[u["role"]] >= 1)
        return {"csv": to_csv(["title", "source", "site", "url", "snippet", "date", "priority", "types", "keyword", "state", "found"], [[r["title"], osint.SOURCES[r["source"]], r["site"], r["url"], r["snippet"], r["date"], r["priority"], "; ".join(r["types"]), r["keyword"], r["state"], r["found"]] for r in rows]), "name": "osint.csv"}
    return {"rows": rows[:400], "total": len(rows), "count": count}


@route("osint/mark", "volunteer")
def r_osint_mark(u, b):
    need(b.get("state") in ("new", "useful", "dismissed"), "Unknown state.", 400)
    with VAULT.bulk():
        for i in (b.get("ids") or [])[:1000]:
            r = VAULT.get("osint", S(i, 40))
            if r:
                VAULT.put("osint", r["id"], {**r, "state": b["state"]})
    return {"ok": True}


# ── Dashboard ─────────────────────────────────────────────────────────────────
@route("stats", "viewer")
def r_stats(u, b):
    cs = visible_cases(u)
    today = dt.date.today()
    weeks = [today - dt.timedelta(days=today.weekday() + 7 * i) for i in range(11, -1, -1)]
    per = {w.isoformat(): 0 for w in weeks}
    types, chans = {}, {}
    for c in cs:
        d = dt.date.fromisoformat(c["created"][:10])
        w = (d - dt.timedelta(days=d.weekday())).isoformat()
        if w in per:
            per[w] += 1
        types[engine.TYPES.get(c["type"], "Not classified")] = types.get(engine.TYPES.get(c["type"], "Not classified"), 0) + 1
        if c["channel"]:
            chans[c["channel"]] = chans.get(c["channel"], 0) + 1
    top = lambda d: sorted(d.items(), key=lambda x: -x[1])[:8]
    openc = [c for c in cs if c["status"] in ("new", "ready")]
    month = (dt.datetime.now() - dt.timedelta(days=30)).isoformat()
    ps = [p for p in VAULT.all("patrol").values() if p["start"] >= month and (p["by"] == u["id"] or RANK[u["role"]] >= 2)] if RANK[u["role"]] else []
    new = [r for r in VAULT.all("osint").values() if r["state"] == "new"]
    news = sorted((r for r in VAULT.all("osint").values() if r["state"] != "dismissed" and r.get("kind", "news") == "news"), key=lambda r: r["date"] or r["found"], reverse=True)
    return {"total": len(cs), "open": len(openc), "ready": sum(1 for c in openc if c["status"] == "ready"), "spf": sum(1 for c in cs if any(r["to"] == "spf" for r in c.get("reports", []))), "removed": sum(1 for c in cs if c["status"] == "removed"),
            "patrols": len(ps), "searches": sum(len(p["searches"]) for p in ps), "registry": len(VAULT.all("ind")), "sites_new": sum(1 for r in new if r.get("kind") == "site"),
            "weeks": list(per.items()), "types": top(types), "channels": top(chans),
            "todo": [{"id": c["id"], "ref": c["ref"], "title": c["title"], "missing": reporting.missing(c), "status": c["status"], "followup": c["followup"]} for c in sorted(openc, key=lambda c: (c["status"] != "ready", c["followup"] or "9", c["created"]))[:8]],
            "news": [{k: r[k] for k in ("title", "url", "site", "date", "priority")} for r in news[:6]], "scope": "all" if RANK[u["role"]] >= 2 else "own", "feeds": FEEDS.info}


@route("content", "viewer")
def r_content(u, b):
    return {"hotlines": content.HOTLINES, "links": content.LINKS, "checked": content.CHECKED, "rules": content.RULES, "platform_help": content.PLATFORM_HELP, "first": content.FIRST, "playbooks": content.PLAYBOOKS, "replies": content.REPLIES, "types": engine.TYPES,
            "tips": {k: {"what": v[0], "do": v[1]} for k, v in content.TIPS.items()}, "channels": CHANNELS, "statuses": STATUSES, "kinds": sorted(KINDS)}


# ── Accounts ──────────────────────────────────────────────────────────────────
@route("users", "admin")
def r_users(u, b):
    live = {s["uid"] for s in SESSIONS.values()}
    return {"users": [{**x, "online": x["id"] in live} for x in VAULT.users()], "roles": ROLES}


def temp_password():
    return "-".join("".join(secrets.choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(4)) for _ in range(4))


@route("users/create", "admin")
def r_user_create(u, b):
    pw = temp_password()
    VAULT.create_user(b.get("username"), b.get("display"), b.get("role"), pw)
    VAULT.log(u["username"], "user.create", f"{S(b.get('username'))} as {b.get('role')}")
    return {"password": pw}


@route("users/update", "admin")
def r_user_update(u, b):
    t = VAULT.user(S(b.get("id"), 40))
    VAULT.update_user(t["id"], S(b.get("display"), 80), b.get("role"), bool(b.get("active")))
    if t["role"] != b.get("role") or not b.get("active"):
        drop_sessions(t["id"], CTX.token if t["id"] == u["id"] and b.get("active") else None)
    VAULT.log(u["username"], "user.update", f"{t['username']}: role {b.get('role')}, {'active' if b.get('active') else 'disabled'}")
    return {"ok": True}


@route("users/reset", "admin")
def r_user_reset(u, b):
    t = VAULT.user(S(b.get("id"), 40))
    need(t["id"] != u["id"], "Use “My account” to change your own password.", 400)
    pw = temp_password()
    VAULT.set_password(t["id"], pw, True)
    drop_sessions(t["id"])
    VAULT.log(u["username"], "user.reset", t["username"])
    return {"password": pw}


@route("users/delete", "admin")
def r_user_delete(u, b):
    t = VAULT.user(S(b.get("id"), 40))
    need(t["id"] != u["id"], "You cannot delete your own account.", 400)
    VAULT.delete_user(t["id"])
    drop_sessions(t["id"])
    VAULT.log(u["username"], "user.delete", t["username"])
    return {"ok": True}


@route("audit", "admin")
def r_audit(u, b):
    return VAULT.audit(1000)


@route("password")
def r_password(u, b):
    VAULT.verify(u["id"], b.get("current"))
    need(b.get("new") != b.get("current"), "Choose a password different from the current one.", 400)
    VAULT.set_password(u["id"], b.get("new"), False)
    drop_sessions(u["id"], CTX.token)
    VAULT.log(u["username"], "password.change", "")
    return {"ok": True}


@route("recovery/new", "admin")
def r_recovery(u, b):
    VAULT.verify(u["id"], b.get("current"))
    code = VAULT._new_recovery()
    VAULT.log(u["username"], "recovery.new", "Old recovery code no longer works")
    return {"code": code}


# ── Settings ──────────────────────────────────────────────────────────────────
@route("settings", "admin")
def r_settings(u, b):
    s = settings()
    return {**{k: s[k] for k in ("org", "idle", "monitor", "keywords", "sources", "form_name", "form_url", "group_name", "group_url")}, "keys": {k: bool(s["keys"].get(k)) for k in ("virustotal", "safebrowsing", "urlhaus")},
            "feeds": FEEDS.info, "folder": str(DATA), "backups": sorted((p.name for p in (DATA / "backups").glob("*.db")), reverse=True)[:12]}


@route("settings/save", "admin")
def r_settings_save(u, b):
    s = settings()
    if "org" in b:
        s["org"] = S(b["org"], 80) or "Cyber Guardian volunteers"
    for k in ("form_name", "group_name"):
        if k in b:
            s[k] = S(b[k], 80) or {"form_name": content.FORM["name"], "group_name": "Volunteer group"}[k]
    for k in ("form_url", "group_url"):
        if k in b:
            v = S(b[k], 500)
            need(not v or re.match(r"https://[\w.-]+\.[a-z]{2,}(?:/|$)", v), "Links must start with https://", 400)
            s[k] = v or (content.FORM["url"] if k == "form_url" else "")
    if "idle" in b:
        s["idle"] = max(5, min(240, int(b["idle"])))
    if "monitor" in b:
        s["monitor"] = int(b["monitor"]) if int(b["monitor"]) in (0, 1, 3, 6, 12, 24) else 0
    if "keywords" in b:
        s["keywords"] = [S(k, 100) for k in b["keywords"] if S(k)][:40]
    if "sources" in b:
        s["sources"] = [k for k in b["sources"] if k in osint.SOURCES]
    for k, v in (b.get("keys") or {}).items():
        if k in ("virustotal", "safebrowsing", "urlhaus") and v is not None:
            need(re.fullmatch(r"[\x21-\x7e]{0,200}", S(v, 300)), "That key contains characters that are not allowed.", 400)
            s["keys"] = {**s["keys"], k: S(v, 200)}
    VAULT.put("settings", "main", s)
    VAULT.log(u["username"], "settings", ", ".join(k for k in b if not k.startswith("_")))
    return {"ok": True}


@route("feeds/update", "volunteer")
def r_feeds(u, b):
    return {"feeds": FEEDS.update()}


@route("backup", "admin")
def r_backup(u, b):
    p = VAULT.backup()
    VAULT.log(u["username"], "backup", p.name)
    return {"path": str(p)}


# ── Sessions ──────────────────────────────────────────────────────────────────
def drop_sessions(uid, keep=None):
    for t in [t for t, s in SESSIONS.items() if s["uid"] == uid and t != keep]:
        SESSIONS.pop(t, None)
    if not SESSIONS:
        lock_when_idle()


def lock_when_idle():
    SCAN.stop.set()
    VAULT.lock_vault()


def quit_app():
    try:
        VAULT.close()
    finally:
        os._exit(0)


def background():
    """Session expiry, daily backup, OSINT monitor, and exit when the window is long gone."""
    idle_ticks, last_seen = 0, 0
    while True:
        time.sleep(10)
        try:
            idle_ticks, last_seen = (0, LAST["tick"]) if LAST["tick"] != last_seen else (idle_ticks + 1, last_seen)
            if idle_ticks > 360:  # an hour with no open page
                quit_app()
            t = time.time()
            for k in [k for k, s in SESSIONS.items() if t - s["seen"] > s["idle"]]:
                SESSIONS.pop(k, None)
            if VAULT.key and not SESSIONS:
                lock_when_idle()
            if VAULT.key and SESSIONS:
                VAULT.auto_backup()
                s = settings()
                if s["monitor"] and not SCAN.state["running"] and (not s["last_monitor"] or dt.datetime.now() - dt.datetime.fromisoformat(s["last_monitor"]) > dt.timedelta(hours=s["monitor"])):
                    VAULT.put("settings", "main", {**s, "last_monitor": now()})
                    SCAN.start(s["keywords"], s["sources"], "automatic monitor")
        except Exception:
            log_error()


def log_error():
    try:
        p = DATA / "error.log"
        if p.exists() and p.stat().st_size > 500_000:
            p.unlink()
        with p.open("a", encoding="utf-8") as f:
            f.write(f"{now()}\n{traceback.format_exc()}\n")
    except OSError:
        pass


STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"), "/style.css": ("style.css", "text/css; charset=utf-8"), "/jsQR.js": ("jsQR.js", "text/javascript; charset=utf-8")}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ScamSniffer"
    sys_version = ""
    timeout = 120

    def log_message(self, *a):
        pass

    def reply(self, status, body, ctype="application/json; charset=utf-8", cookie=None):
        if not isinstance(body, bytes):
            body = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(status)
        for k, v in {"Content-Type": ctype, "Content-Length": len(body), "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
                     "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"}.items():
            self.send_header(k, str(v))
        if cookie is not None:
            self.send_header("Set-Cookie", f"ss{self.server.server_port}={cookie}; HttpOnly; SameSite=Strict; Path=/" + ("" if cookie else "; Max-Age=0"))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def local(self):
        """Refuse requests that arrive under any other name (stops DNS-rebinding attacks)."""
        return self.headers.get("Host") in (f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}")

    def do_GET(self):
        path = self.path.split("?")[0]
        if not self.local():
            return self.reply(403, {"error": "Not allowed"})
        if path == "/hello":
            return self.reply(200, {"app": "ScamSniffer", "version": VERSION})
        if path not in STATIC:
            return self.reply(404, {"error": "Not found"})
        LAST["tick"] += 1
        name, ctype = STATIC[path]
        self.reply(200, (HERE / "web" / name).read_bytes(), ctype)

    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if not 0 <= n <= 60_000_000:
            self.close_connection = True
            return self.reply(413, {"error": "That file is too large (60 MB maximum)."})
        raw = self.rfile.read(n)
        origin = self.headers.get("Origin")
        if not self.local() or self.headers.get("X-Scam-Sniffer") != "1" or (origin and origin != f"http://{self.headers.get('Host')}"):
            return self.reply(403, {"error": "Not allowed"})
        LAST["tick"] += 1
        path = self.path.split("?")[0].removeprefix("/api/")
        try:
            if self.headers.get("Content-Type", "").startswith("application/octet-stream"):
                b = {**{k: v[0] for k, v in urllib.parse.parse_qs(self.path.partition("?")[2]).items()}, "_raw": raw}
                if self.headers.get("X-Passphrase"):
                    b["passphrase"] = urllib.parse.unquote(self.headers["X-Passphrase"])
            else:
                b = json.loads(raw or b"{}")
                need(isinstance(b, dict), "Bad request.", 400)
                b["_raw"] = b""
            self.handle_api(path, b)
        except UserError as e:
            self.reply(e.status, {"error": str(e)})
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.reply(400, {"error": "Bad request."})
        except CryptoError:
            log_error()
            self.reply(500, {"error": "Some stored data could not be decrypted. Restore a backup from the data folder."})
        except (ConnectionError, TimeoutError):
            pass
        except Exception:
            log_error()
            self.reply(500, {"error": "Something went wrong. Details are in data\\error.log."})

    def session(self):
        m = re.search(rf"(?:^|;\s*)ss{self.server.server_port}=([\w-]+)", self.headers.get("Cookie") or "")
        s = SESSIONS.get(m.group(1)) if m else None
        return (m.group(1), s) if s and time.time() - s["seen"] <= s["idle"] else (None, None)

    def open_session(self, r, extra=None):
        upgrade_cases()
        t = secrets.token_urlsafe(32)
        SESSIONS[t] = {"uid": r["id"], "seen": time.time(), "idle": settings()["idle"] * 60}
        if FEEDS.stale():
            net.POOL.submit(FEEDS.update)
        self.reply(200, {"user": VAULT.public(r), **(extra or {})}, cookie=t)

    def handle_api(self, path, b):
        token, s = self.session()
        if path == "status":
            u = VAULT.public(VAULT.user(s["uid"])) if s else None
            return self.reply(200, {"setup": VAULT.is_setup, "user": u, "version": VERSION, "org": settings()["org"] if s else "", "idle": s["idle"] if s else 0})
        if path == "setup":
            need(b.get("password") == b.get("confirm"), "The two passwords do not match.", 400)
            code = VAULT.setup(b.get("username"), b.get("display"), b.get("password"))
            return self.open_session(VAULT.db.execute("SELECT * FROM users").fetchone(), {"recovery": code})
        if path == "login":
            return self.open_session(VAULT.login(b.get("username"), b.get("password")))
        if path == "recover":
            need(b.get("password") == b.get("confirm"), "The two passwords do not match.", 400)
            time.sleep(.5)
            code = VAULT.recover(b.get("code"), b.get("username"), b.get("password"))
            return self.open_session(VAULT.login(b.get("username"), b.get("password")), {"recovery": code})
        if path == "ping":
            return self.reply(200, {"signed_in": bool(s), "left": int(s["idle"] - (time.time() - s["seen"])) if s else 0, "scan": SCAN.state["running"]})
        if path == "logout":
            if token:
                VAULT.log(VAULT.user(s["uid"])["username"], "logout", "")
                SESSIONS.pop(token, None)
                if not SESSIONS:
                    lock_when_idle()
            return self.reply(200, {"ok": True}, cookie="")
        need(s, "Please sign in.", 401)
        u = dict(VAULT.user(s["uid"]))
        need(u["active"], "This account is disabled.", 401)
        if path != "osint/status":
            s["seen"] = time.time()
        if path == "exit":
            need(u["role"] == "admin" or len({x["uid"] for x in SESSIONS.values()}) == 1, "Other people are signed in.")
            self.reply(200, {"ok": True})
            threading.Timer(.4, quit_app).start()
            return
        need(path in ROUTES, "Not found.", 404)
        fn, role = ROUTES[path]
        need(not u["must_change"] or path == "password", "Please choose a new password first.", 403)
        need(role is None or RANK[u["role"]] >= RANK[role])
        CTX.user, CTX.token = u, token
        try:
            self.reply(200, fn(u, b))
        finally:
            CTX.user = CTX.token = None


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def handle_error(self, *a):  # a closed browser tab is not an error
        pass


def open_window(url):
    """Prefer an app-style Edge window; fall back to the default browser."""
    if os.environ.get("SCAMSNIFFER_NO_BROWSER"):
        return
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"), os.environ.get("LocalAppData")):
        p = Path(base or "?") / "Microsoft/Edge/Application/msedge.exe"
        if p.exists():
            import subprocess
            subprocess.Popen([str(p), f"--app={url}", "--window-size=1360,900"], close_fds=True)
            return
    webbrowser.open(url)


def main():
    global VAULT, SCAN, FEEDS
    try:
        DATA.mkdir(parents=True, exist_ok=True)
        (DATA / ".write").write_text("ok")
        (DATA / ".write").unlink()
    except OSError:
        raise SystemExit("This folder is read-only. Extract the whole ZIP to Documents or a USB drive, then start again.")
    port_file = DATA / "port.txt"
    try:  # already running from this folder? just open its window
        port = int(port_file.read_text())
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"http://127.0.0.1:{port}/hello", timeout=2) as r:
            if json.load(r).get("app") == "ScamSniffer":
                return open_window(f"http://127.0.0.1:{port}/")
    except (OSError, ValueError):
        pass
    for p in (DATA / "tmp").glob("*"):  # screenshots left by a crash
        shutil.rmtree(p, ignore_errors=True) if p.is_dir() else p.unlink(missing_ok=True)
    VAULT = Vault(DATA)
    FEEDS = net.Feeds(DATA)
    SCAN = osint.Scanner(VAULT, FEEDS)
    want = int(os.environ.get("SCAMSNIFFER_PORT") or 8760)
    for port in [*range(want, want + 20), 0]:
        try:
            srv = Server(("127.0.0.1", port), Handler)
            break
        except OSError:
            continue
    port_file.write_text(str(srv.server_port))
    threading.Thread(target=background, daemon=True).start()
    threading.Timer(.3, open_window, [f"http://127.0.0.1:{srv.server_port}/"]).start()
    srv.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except BaseException as e:
        if isinstance(e, KeyboardInterrupt):
            raise SystemExit
        import ctypes
        if not isinstance(e, SystemExit):
            log_error()
        if not os.environ.get("SCAMSNIFFER_NO_BROWSER"):
            ctypes.windll.user32.MessageBoxW(0, str(e) or "Scam Sniffer could not start.", "Scam Sniffer", 0x10)
        raise
