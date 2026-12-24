"""Scam Sniffer v4: local web server and API. Listens on this PC only (127.0.0.1)."""
import base64, csv, datetime as dt, hashlib, html, http.server, io, json, os, re, secrets, sys, threading, time, traceback, urllib.parse, urllib.request, webbrowser
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import content, engine, net, osint, tools
from vault import ROLES, CryptoError, UserError, Vault, now, open_bundle, seal_bundle

VERSION = "4.0"
DATA = Path(os.environ.get("SCAMSNIFFER_DATA") or HERE.parent / "data")
RANK = {"viewer": 0, "volunteer": 1, "lead": 2, "admin": 3}
STATUSES = ["new", "reviewing", "advised", "reported", "closed"]
KINDS = {"phone", "domain", "email", "bank", "wallet", "telegram", "uen", "ip"}
CHANNELS = ["", "WhatsApp", "SMS", "Phone call", "Telegram", "E-mail", "Facebook / Instagram", "Carousell / marketplace", "Website", "In person", "Other"]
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
    d = {"org": "Cyber Guardian volunteers", "idle": 20, "keys": {}, "monitor": 0, "keywords": osint.KEYWORDS["Scam reports"][:5], "sources": osint.DEFAULT_SOURCES, "last_monitor": ""}
    d.update(VAULT.get("settings", "main") or {})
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


# ── Cases ─────────────────────────────────────────────────────────────────────
def can_see(u, c):
    return RANK[u["role"]] >= 2 or (RANK[u["role"]] == 1 and u["id"] in (c["created_by"], c["owner"]))


def visible_cases(u):
    return [c for c in VAULT.all("case").values() if can_see(u, c)]


def case_for(u, id_):
    c = VAULT.get("case", S(id_, 40))
    need(c and can_see(u, c), "Case not found.", 404)
    return json.loads(json.dumps(c))


def slim(a):
    a = a if isinstance(a, dict) else {}
    return {k: a.get(k) for k in ("score", "level", "label", "types", "findings", "indicators", "matches", "at", "sender") if a.get(k) is not None}


def case_fields(c, b):
    for k, n in (("title", 160), ("person", 120), ("contact", 120), ("text", 60_000), ("report_no", 80), ("followup", 10)):
        if k in b:
            c[k] = S(b[k], n)
    if "channel" in b:
        need(b["channel"] in CHANNELS, "Unknown channel.", 400)
        c["channel"] = b["channel"]
    if "status" in b:
        need(b["status"] in STATUSES, "Unknown status.", 400)
        c["status"] = b["status"]
    if "type" in b:
        c["type"] = b["type"] if b["type"] in engine.TYPES else ""
    if "loss" in b:
        try:
            c["loss"] = round(max(0.0, min(1e9, float(str(b["loss"] or 0).replace(",", "").replace("$", "")))), 2)
        except ValueError:
            raise UserError("Enter the loss as a number, for example 1200.")
        need(c["loss"] == c["loss"], "Enter the loss as a number.", 400)
    if c.get("followup"):
        need(re.fullmatch(r"\d{4}-\d\d-\d\d", c["followup"]), "Pick a valid follow-up date.", 400)


@route("cases", "volunteer")
def r_cases(u, b):
    n = names()
    keep = ("id", "ref", "title", "status", "type", "channel", "loss", "created", "updated", "owner", "followup")
    q = S(b.get("q")).lower()
    rows = [{**{k: c.get(k) for k in keep}, "owner_name": n.get(c["owner"], "former member"), "score": c["assessment"].get("score", 0), "level": c["assessment"].get("level", "none")}
            for c in visible_cases(u) if not q or q in json.dumps(c, ensure_ascii=False).lower()]
    return {"cases": sorted(rows, key=lambda c: c["updated"], reverse=True)}


@route("case/create", "volunteer")
def r_case_create(u, b):
    with VAULT.lock:
        year = dt.date.today().year
        last = max([int(c["ref"].rsplit("-", 1)[1]) for c in VAULT.all("case").values() if c["ref"].startswith(f"SS-{year}-")] or [0])
        c = {"id": secrets.token_hex(8), "ref": f"SS-{year}-{last + 1:04d}", "created": now(), "updated": now(), "created_by": u["id"], "owner": u["id"], "title": "", "status": "new",
             "type": "", "channel": "", "person": "", "contact": "", "loss": 0, "text": "", "report_no": "", "followup": "", "assessment": slim(b.get("assessment")),
             "notes": [], "evidence": [], "history": [{"at": now(), "by": u["display"], "text": "Case opened"}]}
        case_fields(c, b)
        # The assessment is recomputed here when possible, so a saved case never relies on the browser alone.
        if c["text"]:
            fresh = analyse(c["text"], [f for f in (b.get("assessment") or {}).get("findings", []) if isinstance(f, dict) and f.get("source") in ("online", "file", "email") and isinstance(f.get("weight"), (int, float)) and 0 <= f["weight"] <= 1 and isinstance(f.get("types"), list)][:40])
            c["assessment"] = slim(fresh)
        c["type"] = c["type"] or next((t["key"] for t in c["assessment"].get("types") or []), "")
        c["title"] = c["title"] or (engine.TYPES.get(c["type"]) or "Check") + (f" via {c['channel']}" if c["channel"] else "")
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
        VAULT.log(u["username"], "case.create", c["ref"])
    return {"id": c["id"], "ref": c["ref"], "registered": n}


@route("case/get", "volunteer")
def r_case_get(u, b):
    c = case_for(u, b.get("id"))
    n = names()
    ind = c["assessment"].get("indicators") or {}
    rel = [{"id": o["id"], "ref": o["ref"], "title": o["title"]} for o in visible_cases(u) if o["id"] != c["id"] and any(set(v) & set((o["assessment"].get("indicators") or {}).get(k, [])) for k, v in ind.items())]
    return {"case": c, "owner_name": n.get(c["owner"], "former member"), "related": rel[:10], "people": [{"id": x["id"], "name": x["display"]} for x in VAULT.users() if x["active"] and x["role"] != "viewer"]}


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
        ch = [k for k in ("title", "status", "type", "channel", "person", "contact", "loss", "report_no", "followup", "owner", "text") if c.get(k) != old.get(k)]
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
        ev = b.get("evidence")
        if isinstance(ev, dict):
            need(re.fullmatch(r"[0-9a-f]{64}", str(ev.get("sha256"))), "Bad fingerprint.", 400)
            c["evidence"].append({"at": now(), "by": u["display"], "name": S(ev.get("name")), "size": int(ev.get("size") or 0), "sha256": ev["sha256"]})
            c["history"].append({"at": now(), "by": u["display"], "text": f"Evidence fingerprint recorded: {S(ev.get('name'))}"})
        else:
            t = S(b.get("text"), 5000)
            need(t, "Write a note first.", 400)
            c["notes"].append({"at": now(), "by": u["display"], "text": t})
        c["updated"] = now()
        VAULT.put("case", c["id"], c)
    return {"ok": True}


@route("case/delete", "admin")
def r_case_delete(u, b):
    c = case_for(u, b.get("id"))
    VAULT.delete("case", c["id"])
    VAULT.log(u["username"], "case.delete", c["ref"])
    return {"ok": True}


@route("case/report", "volunteer")
def r_case_report(u, b):
    c = case_for(u, b.get("id"))
    e = lambda v: html.escape(str(v or "—"))
    hide = bool(b.get("redact"))
    show = (lambda t: engine.redact(t)[0]) if hide else (lambda t: t)
    a = c["assessment"]
    li = "".join(f"<li><b>{e(f['title'])}</b><br>{e(f['why'])}" + (f"<br><span class=q>{e(show(engine.defang(f.get('evidence') or '')))}</span>" if f.get("evidence") else "") + "</li>" for f in a.get("findings") or [])
    ind = "".join(f"<tr><th>{e(k)}</th><td>{e(', '.join(engine.defang(x) if k in ('domain', 'email') else x for x in v))}</td></tr>" for k, v in (a.get("indicators") or {}).items())
    rows = lambda xs, f: "".join(f"<tr><td class=n>{e(x['at'].replace('T', ' '))}</td><td>{e(x['by'])}</td><td>{f(x)}</td></tr>" for x in xs)
    person = "[hidden]" if hide and c["person"] else c["person"]
    contact = "[hidden]" if hide and c["contact"] else c["contact"]
    doc = f"""<!DOCTYPE html><html lang=en><meta charset=utf-8><title>{e(c['ref'])} case report</title><style>
body{{font:14px/1.5 "Segoe UI",sans-serif;color:#191919;max-width:800px;margin:32px auto;padding:0 24px}}h1{{font-size:24px;margin:0}}h2{{font-size:16px;margin:28px 0 8px;border-bottom:1px solid #ccc;padding-bottom:4px}}
table{{border-collapse:collapse;width:100%}}th,td{{text-align:left;vertical-align:top;padding:5px 12px 5px 0;border-bottom:1px solid #eee;overflow-wrap:anywhere}}th{{width:170px;font-weight:600}}.n{{white-space:nowrap}}
pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f5f5;padding:12px;font:13px/1.5 Consolas,monospace}}.q{{color:#555}}li{{margin-bottom:8px}}.s{{color:#555}}</style>
<h1>{e(c['title'])}</h1><p class=s>{e(c['ref'])} · {e(settings()['org'])} · printed {e(now().replace('T', ' '))} by {e(u['display'])}</p>
<h2>Summary</h2><table><tr><th>Assessment</th><td>{e(a.get('label'))} ({e(a.get('score', 0))}/100)</td></tr><tr><th>Scam type</th><td>{e(engine.TYPES.get(c['type']))}</td></tr>
<tr><th>Status</th><td>{e(c['status'])}</td></tr><tr><th>Received by</th><td>{e(c['channel'])}</td></tr><tr><th>Reported loss</th><td>S${c['loss']:,.2f}</td></tr><tr><th>Person helped</th><td>{e(person)}</td></tr><tr><th>Contact</th><td>{e(contact)}</td></tr>
<tr><th>Police report no.</th><td>{e(c['report_no'])}</td></tr><tr><th>Opened</th><td>{e(c['created'].replace('T', ' '))}</td></tr></table>
<h2>Warning signs</h2><ol>{li or '<li>None recorded</li>'}</ol><h2>Numbers, sites and accounts</h2><table>{ind or '<tr><td>None found</td></tr>'}</table>
<h2>Original message</h2><pre>{e(show(engine.defang(c['text'])))}</pre>
<h2>Evidence fingerprints (SHA-256)</h2><table>{rows(c['evidence'], lambda x: e(x['name']) + '<br><small>' + e(x['sha256']) + '</small>') or '<tr><td>None</td></tr>'}</table>
<h2>Notes</h2><table>{rows(c['notes'], lambda x: e(show(x['text']))) or '<tr><td>None</td></tr>'}</table><h2>History</h2><table>{rows(c['history'], lambda x: e(x['text']))}</table>
<p class=s>Links are written as hxxp and [.] so they cannot be clicked by accident. This is a volunteer's assessment, not an official finding. It is not a police report.</p></html>"""
    VAULT.log(u["username"], "case.report", c["ref"] + (" (personal data hidden)" if hide else ""))
    return {"html": doc, "name": f"{c['ref']}.html"}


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
    rows = [[c["ref"], c["created"], c["status"], engine.TYPES.get(c["type"], ""), c["channel"], c["loss"], c["assessment"].get("score", 0), n.get(c["owner"], ""), c["report_no"], c["title"]] for c in visible_cases(u)]
    VAULT.log(u["username"], "cases.export", f"{len(rows)} cases")
    return {"csv": to_csv(["ref", "created", "status", "type", "channel", "loss_sgd", "score", "owner", "police_report", "title"], rows), "name": "cases.csv"}


@route("bundle/export", "lead")
def r_bundle_export(u, b):
    ids = set(b.get("ids") or [])
    cases = [c for c in visible_cases(u) if not ids or c["id"] in ids] if b.get("cases", True) else []
    raw = seal_bundle({"v": 1, "from": settings()["org"], "at": now(), "cases": cases, "ind": list(VAULT.all("ind").values())}, str(b.get("passphrase") or ""))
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
                     "created_by": S(x["created_by"], 40), "owner": S(x["owner"], 40), "title": "", "status": "new", "type": "", "channel": "", "person": "", "contact": "", "loss": 0, "text": "", "report_no": "", "followup": "",
                     "notes": [{"at": S(i["at"], 19), "by": S(i["by"]), "text": S(i["text"], 5000)} for i in x["notes"]], "history": [{"at": S(i["at"], 19), "by": S(i["by"]), "text": S(i["text"], 500)} for i in x["history"]],
                     "evidence": [{"at": S(i["at"], 19), "by": S(i["by"]), "name": S(i["name"]), "size": int(i["size"]), "sha256": S(i["sha256"], 64)} for i in x["evidence"]]}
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
            VAULT.put("case", c["id"], c)
            updated, added = updated + bool(mine), added + (not mine)
        for x in d.get("ind", [])[:200_000]:
            try:
                if not VAULT.get("ind", ind_id(x["kind"], norm_ind(x["kind"], x["value"]))):
                    save_ind(u, x["kind"], x["value"], x["status"], x.get("type", ""), x.get("label", ""))
                    regs += 1
            except (KeyError, TypeError, UserError):
                continue
    VAULT.log(u["username"], "bundle.import", f"{added} new, {updated} updated cases, {regs} registry entries from {S(d.get('from'), 80)}")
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
    return {"keywords": osint.KEYWORDS, "sources": osint.SOURCES, "dorks": osint.DORKS, "chosen": s["keywords"], "chosen_sources": s["sources"], "monitor": s["monitor"]}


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
    rows = [r for r in VAULT.all("osint").values() if (not st or r["state"] == st) and (not q or q in f"{r['title']} {r['snippet']} {r['site']}".lower()) and (not b.get("priority") or r["priority"] == b["priority"])]
    rows.sort(key=lambda r: r["date"] or r["found"], reverse=True)
    if b.get("csv"):
        need(RANK[u["role"]] >= 1)
        return {"csv": to_csv(["title", "source", "site", "url", "snippet", "date", "priority", "types", "keyword", "state", "found"], [[r["title"], osint.SOURCES[r["source"]], r["site"], r["url"], r["snippet"], r["date"], r["priority"], "; ".join(r["types"]), r["keyword"], r["state"], r["found"]] for r in rows]), "name": "osint.csv"}
    return {"rows": rows[:400], "total": len(rows)}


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
    openc = [c for c in cs if c["status"] != "closed"]
    news = sorted((r for r in VAULT.all("osint").values() if r["state"] != "dismissed"), key=lambda r: r["date"] or r["found"], reverse=True)
    return {"total": len(cs), "open": len(openc), "loss": sum(c["loss"] for c in cs), "high": sum(1 for c in openc if c["assessment"].get("level") == "high"), "registry": len(VAULT.all("ind")),
            "confirmed": sum(1 for r in VAULT.all("ind").values() if r["status"] == "confirmed"), "osint_new": sum(1 for r in VAULT.all("osint").values() if r["state"] == "new"),
            "weeks": list(per.items()), "types": top(types), "channels": top(chans), "due": sorted([{"id": c["id"], "ref": c["ref"], "title": c["title"], "followup": c["followup"]} for c in openc if c["followup"] and c["followup"] <= (today + dt.timedelta(days=3)).isoformat()], key=lambda c: c["followup"])[:8],
            "news": [{k: r[k] for k in ("title", "url", "site", "date", "priority")} for r in news[:6]], "scope": "all" if RANK[u["role"]] >= 2 else "own", "feeds": FEEDS.info}


@route("content", "viewer")
def r_content(u, b):
    return {"hotlines": content.HOTLINES, "links": content.LINKS, "checked": content.CHECKED, "first": content.FIRST, "playbooks": content.PLAYBOOKS, "replies": content.REPLIES, "types": engine.TYPES,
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
    return {**{k: s[k] for k in ("org", "idle", "monitor", "keywords", "sources")}, "keys": {k: bool(s["keys"].get(k)) for k in ("virustotal", "safebrowsing", "urlhaus")},
            "feeds": FEEDS.info, "folder": str(DATA), "backups": sorted((p.name for p in (DATA / "backups").glob("*.db")), reverse=True)[:12]}


@route("settings/save", "admin")
def r_settings_save(u, b):
    s = settings()
    if "org" in b:
        s["org"] = S(b["org"], 80) or "Cyber Guardian volunteers"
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
    for p in (DATA / "tmp").glob("*.img"):  # screenshots left by a crash
        p.unlink(missing_ok=True)
    VAULT = Vault(DATA)
    SCAN = osint.Scanner(VAULT)
    FEEDS = net.Feeds(DATA)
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
