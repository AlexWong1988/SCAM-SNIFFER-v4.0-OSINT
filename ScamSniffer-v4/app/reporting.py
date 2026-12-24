"""Turns findings into text for the volunteer group, answers for the police form, and evidence packs.
Nothing is sent automatically: a volunteer always reviews and submits."""
import csv, datetime as dt, html, io, re, urllib.parse, zipfile

import content, engine

TO = {"group": "the volunteer group", "spf": "the police form", "platform": "the platform"}
KIND = {"phone": "Phone", "domain": "Website", "email": "E-mail", "bank": "Bank account", "wallet": "Crypto wallet", "telegram": "Telegram", "uen": "UEN", "ip": "IP address"}
sg = lambda s: (s or "").replace("T", " ")[:16]


def missing(c):
    """What a reviewer would ask for before this can be reported."""
    out = []
    if not c.get("link") and not c.get("account") and not any((c["assessment"].get("indicators") or {}).values()):
        out.append("web address, account name or number")
    if not c.get("channel"):
        out.append("platform")
    if not c.get("seen"):
        out.append("date and time seen")
    if not c["evidence"]:
        out.append("screenshot")
    if not c.get("summary") and not c.get("text"):
        out.append("description")
    return out


def idents(c, safe):
    f = lambda k, v: engine.defang(v) if safe and k in ("domain", "email") else v
    return [(KIND.get(k, k), [f(k, x) for x in v]) for k, v in (c["assessment"].get("indicators") or {}).items() if v]


def group_text(cs, who, org):
    """Links are defanged so that nobody in the chat taps them by accident."""
    out = [f"*Scam finding{'s' if len(cs) > 1 else ''}: {org}*"]
    for i, c in enumerate(cs, 1):
        a = c["assessment"]
        out += ["", f"{str(i) + '. ' if len(cs) > 1 else ''}*{c['title']}* ({c['ref']})", f"Type: {engine.TYPES.get(c['type'], 'Not classified')}"]
        if c["channel"]:
            out.append(f"Where: {c['channel']}")
        if c["link"]:
            out.append(f"Link: {engine.defang(c['link'][:300])}")
        if c["account"]:
            out.append(f"Account: {c['account']}")
        out += [f"{k}: {', '.join(v[:6])}" for k, v in idents(c, True) if not (k == "Telegram" and c["account"].lower() in v)]
        if c["seen"]:
            out.append(f"Seen: {sg(c['seen'])}")
        why = [f["title"] for f in a.get("findings") or [] if f["weight"] >= .3][:3]
        if c["summary"]:
            out.append(engine.defang(c["summary"][:500]))
        elif why:
            out.append("Signs: " + "; ".join(why))
        spf = next((r for r in c.get("reports", []) if r["to"] == "spf"), None)
        out.append("Police form: " + (f"submitted {sg(spf['at'])}" + (f", ref {spf['ref']}" if spf["ref"] else "") if spf else "not yet submitted"))
    out += ["", "Do not open the links or contact the accounts." + (f" Found by {who}." if who else "")]
    return "\n".join(out)


def narrative(c):
    a = c["assessment"]
    p = [f"On {sg(c['seen']) or 'the date above'}, I came across " + ("a suspected scam" if c.get("nature", "Scam content") in ("", "Scam content") else f"suspected {c['nature'].lower()}" if "information" not in c["nature"].lower() else "suspected criminal activity") + (f" ({engine.TYPES[c['type']]})" if c["type"] in engine.TYPES and c.get("nature", "Scam content") in ("", "Scam content") else "") + ({"": "", "Website": " on a website", "Other": " online"}.get(c["channel"], f" on {c['channel']}")) + " while observing publicly visible content."]
    if c["summary"]:
        p.append(c["summary"])
    loc = [x for x in (f"Web address: {c['link']}" if c["link"] else "", f"Account or page name: {c['account']}" if c["account"] else "") if x]
    loc += [f"{k}: {', '.join(v)}" for k, v in idents(c, False)]
    if loc:
        p.append("\n".join(loc))
    why = [f["title"] for f in a.get("findings") or [] if f["weight"] >= .3][:6]
    if why:
        p.append("Why it appears suspicious:\n" + "\n".join("- " + w for w in why))
    if c["text"] and c["text"].strip() != c["link"]:
        p.append("Text as shown:\n" + c["text"][:1500] + ("…" if len(c["text"]) > 1500 else ""))
    ev = [e for e in c["evidence"]]
    if ev:
        p.append("Files kept (SHA-256):\n" + "\n".join(f"- {e['name']}: {e['sha256']}" for e in ev[:10]))
    return "\n\n".join(p)


def form_fields(cs):
    """Exact addresses are used here, because the police need the real ones."""
    many = len(cs) > 1
    uniq = lambda xs: list(dict.fromkeys(x for x in xs if x))
    det = "\n\n".join((f"=== {i}. {c['title']} ({c['ref']}) ===\n" if many else "") + narrative(c) for i, c in enumerate(cs, 1))
    first = min((c["seen"] for c in cs if c["seen"]), default="")
    ids = {}
    for c in cs:
        for k, v in idents(c, False):
            ids.setdefault(k, []).extend(v)
    return [f for f in [
        {"label": "Nature or category", "value": "; ".join(uniq(engine.TYPES.get(c["type"], "Suspected scam") for c in cs)), "hint": "Pick the closest option in the form"},
        {"label": "Date seen", "value": f"{dt.datetime.fromisoformat(first):%d/%m/%Y}" if first else ""},
        {"label": "Time seen", "value": first[11:16]},
        {"label": "Location", "value": "Online: " + (", ".join(uniq(c["channel"] for c in cs)) or "internet"), "hint": "If the form needs a street address, say in the details that it happened online"},
        {"label": "Web address", "value": "\n".join(uniq(c["link"] for c in cs))},
        {"label": "Account or page name", "value": "\n".join(uniq(c["account"] for c in cs))},
        {"label": "Numbers and accounts", "value": "\n".join(f"{k}: {', '.join(uniq(v))}" for k, v in ids.items() if k != "Website")},
        {"label": "Details", "value": det, "big": True, "hint": "Read it through and correct it. Report only what you saw"},
    ] if f["value"]]


SITES = {"Facebook": ("facebook.com", "fb.com", "fb.me", "fb.watch"), "Instagram": ("instagram.com",), "Telegram": ("t.me", "telegram.me"), "Tiktok": ("tiktok.com",), "X": ("x.com", "twitter.com"), "Threads": ("threads.net", "threads.com")}
ELSEWHERE = {"carousell.sg": "Carousell", "carousell.com": "Carousell", "youtube.com": "YouTube", "youtu.be": "YouTube", "linkedin.com": "LinkedIn", "reddit.com": "Reddit", "hardwarezone.com.sg": "HardwareZone", "play.google.com": "Google Play", "apps.apple.com": "App Store"}
ORDER = ["Website", "SMS", "Phone Call", "WhatsApp", "Facebook", "Instagram", "Telegram", "Tiktok", "Email Address", "X", "Threads", "Others"]
PHONES = "SMS, Phone Call or WhatsApp"


def is_guardian_form(url):
    return urllib.parse.urlsplit(content.FORM["url"]).path.strip("/") in url


def guardian_form(c):
    """Answers in the order and wording of the Cyber Guardian Plus Reporting Form: one form for each finding."""
    got, ind = {}, c["assessment"].get("indicators") or {}

    def add(where, v):
        if v and v.lower().rstrip("/") not in [x.lower().rstrip("/") for x in got.setdefault(where, [])]:
            got[where].append(v)

    def link(url, host):
        phone = re.search(r"(?:wa\.me/|[?&]phone=)\+?(\d{8,15})", url)
        if phone and (engine.under(host, "wa.me") or engine.under(host, "whatsapp.com")):
            return add("WhatsApp", "+" + phone.group(1))
        where = next((k for k, ds in SITES.items() if any(engine.under(host, d) for d in ds)), None)
        other = next((n for d, n in ELSEWHERE.items() if engine.under(host, d)), None)
        add(where or ("Others" if other else "Website"), url if where or not other else f"{other}: {url}")
    if c["link"]:
        link(c["link"], (engine.find_urls(c["link"]) or [{"host": ""}])[0]["host"])
    urls = [u for u in engine.find_urls(c["text"]) if not engine.is_official(u["host"]) or any(engine.under(u["host"], d) for d in [*ELSEWHERE, *(d for ds in SITES.values() for d in ds)])]
    for u in urls:
        link(u["url"], u["host"])
    known = {u["host"] for u in urls + engine.find_urls(c["link"])}
    for d in ind.get("domain", []):
        if d not in known:
            link(d, d)
    for v in ind.get("telegram", []):
        if not any(v.lstrip("@").lower() in x.lower() for x in got.get("Telegram", [])):
            add("Telegram", v)
    where = {"SMS": "SMS", "Phone call": "Phone Call", "WhatsApp": "WhatsApp"}.get(c["channel"], PHONES)
    for v in ind.get("phone", []):
        if v not in got.get("WhatsApp", []):
            add(where, v)
    for v in ind.get("email", []):
        add("Email Address", v)
    a = c["account"]
    if a and not any(a.lstrip("@").lower() in x.lower() for v in got.values() for x in v):
        on = {"TikTok": "Tiktok"}.get(c["channel"], c["channel"])
        add(on if on in SITES else "Others", a if on in SITES else f"{c['channel'] or 'Platform'}: {a}")
    nature = c.get("nature") or content.NATURES[0]
    out = []
    for k in ORDER[:1] + [PHONES] + ORDER[1:]:
        if got.get(k):
            cap = 3 if k in ("SMS", "Phone Call", "WhatsApp", PHONES) else 10
            hint = "Choose Yes for the one it was used on" if k == PHONES else "Choose Yes, then enter one per row"
            out.append({"label": k, "values": got[k][:cap], "hint": hint + (f". The form takes {cap}; the other {len(got[k]) - cap} are not listed here, so add them to the description" if len(got[k]) > cap else "")})
    return {"nature": nature, "where": out, "why": narrative(c), "why_label": "Describe why this is scam, how and when you came across it." if nature == content.NATURES[0] else "Describe why this is malicious, how and when you came across it."}


def platform_route(c):
    """Where to ask for removal, besides the police form."""
    out = []
    if c["channel"] in content.PLATFORM_HELP:
        out.append({"name": c["channel"], "how": content.PLATFORM_HELP[c["channel"]]})
    if c["link"].startswith("http") and c["channel"] in ("", "Website", "SMS", "E-mail", "Online advertisement", "Other", "WhatsApp"):
        out.append({"name": "Google Safe Browsing", "how": "Makes Chrome and other browsers warn people.", "url": "https://safebrowsing.google.com/safebrowsing/report_phish/?url=" + urllib.parse.quote(c["link"], safe="")})
    return out


def patrol_text(p, name, cases):
    end = p["end"] or dt.datetime.now().isoformat(timespec="seconds")
    mins = max(1, round((dt.datetime.fromisoformat(end) - dt.datetime.fromisoformat(p["start"])).total_seconds() / 60))
    by = {}
    for s in p["searches"]:
        by.setdefault(s["where"], []).append(s["q"])
    out = [f"*Online patrol: {sg(p['start'])}*", f"Volunteer: {name}", f"Duration: {mins // 60} h {mins % 60} min" if mins >= 60 else f"Duration: {mins} min", f"Searches: {len(p['searches'])}"]
    out += [f"- {w}: {', '.join(dict.fromkeys(q for q in qs if q)) or 'browsed'}" for w, qs in by.items()]
    out.append(f"Findings: {len(cases)}")
    out += [f"- {c['ref']} {c['title']}" + (" (police form submitted)" if any(r["to"] == "spf" for r in c.get("reports", [])) else "") for c in cases]
    if p.get("note"):
        out.append("Note: " + p["note"])
    return "\n".join(out)


def summary_text(made, sent, patrols, days, org, who):
    count = lambda xs: "\n".join(f"- {k}: {n}" for k, n in sorted(((k, xs.count(k)) for k in set(xs)), key=lambda x: (-x[1], x[0]))[:8]) or "- none"
    mins = sum((dt.datetime.fromisoformat(p["end"]) - dt.datetime.fromisoformat(p["start"])).total_seconds() / 60 for p in patrols if p["end"])
    return "\n".join([f"*{org}: last {days} day{'s' if days != 1 else ''}*" + (f" ({who})" if who else ""), f"New findings: {len(made)}", f"Submitted to the police form: {len(sent)}", f"Removed or offline: {sum(c['status'] == 'removed' for c in made)}",
                      f"Patrols: {len(patrols)} ({mins / 60:.1f} hours, {sum(len(p['searches']) for p in patrols)} searches)", "", "Scam types", count([engine.TYPES.get(c["type"], "Not classified") for c in made]), "", "Platforms", count([c["channel"] or "Not recorded" for c in made])])


def report_html(c, who, org, with_files=()):
    e = lambda v: html.escape(str(v or "—"))
    a = c["assessment"]
    row = lambda k, v: f"<tr><th>{e(k)}</th><td>{e(v)}</td></tr>"
    pics = "".join(f"<figure><img src='{urllib.parse.quote(p)}' alt=''><figcaption>{e(n)}</figcaption></figure>" for n, p in with_files if n.lower().endswith((".png", ".jpg", ".jpeg", ".webp", ".gif")))
    li = "".join(f"<li><b>{e(f['title'])}</b><br>{e(f['why'])}" + (f"<br><span class=s>{e(engine.defang(f['evidence']))}</span>" if f.get("evidence") else "") + "</li>" for f in a.get("findings") or [])
    log = lambda xs, f: "".join(f"<tr><td class=n>{e(sg(x['at']))}</td><td>{e(x['by'])}</td><td>{f(x)}</td></tr>" for x in xs) or "<tr><td>None</td></tr>"
    return f"""<!DOCTYPE html><html lang=en><meta charset=utf-8><title>{e(c['ref'])}</title><style>
body{{font:14px/1.5 "Segoe UI",sans-serif;color:#191919;max-width:800px;margin:32px auto;padding:0 24px}}h1{{font-size:24px;margin:0}}h2{{font-size:16px;margin:28px 0 8px;border-bottom:1px solid #ccc;padding-bottom:4px}}
table{{border-collapse:collapse;width:100%}}th,td{{text-align:left;vertical-align:top;padding:5px 12px 5px 0;border-bottom:1px solid #eee;overflow-wrap:anywhere}}th{{width:170px}}.n{{white-space:nowrap}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f5f5;padding:12px;font:13px/1.5 Consolas,monospace}}
.s{{color:#555}}li{{margin-bottom:8px}}figure{{margin:12px 0;break-inside:avoid}}img{{max-width:100%;max-height:900px;border:1px solid #ccc}}figcaption{{color:#555;font-size:12px}}</style>
<h1>{e(c['title'])}</h1><p class=s>{e(c['ref'])} · {e(org)} · prepared {dt.datetime.now():%Y-%m-%d %H:%M} by {e(who)}</p>
<h2>Summary</h2><table>{row('Suspected type', engine.TYPES.get(c['type']))}{row('Platform', c['channel'])}{row('Web address', engine.defang(c['link']))}{row('Account or page', c['account'])}{row('Seen (Singapore time)', sg(c['seen']))}{row('Automatic assessment', f"{a.get('label') or 'Not assessed'} ({a.get('score', 0)}/100)")}{''.join(row(k, ', '.join(v)) for k, v in idents(c, True))}</table>
<h2>What was seen</h2><pre>{e(engine.defang(c['summary'] or '') or 'See the text and pictures below.')}</pre>{f"<h2>Text as shown</h2><pre>{e(engine.defang(c['text']))}</pre>" if c['text'] else ''}
<h2>Warning signs</h2><ol>{li or '<li>None recorded</li>'}</ol><h2>Pictures</h2>{pics or '<p>None</p>'}
<h2>Evidence fingerprints (SHA-256)</h2><table>{log(c['evidence'], lambda x: f"{e(x['name'])}<br><small>{e(x['sha256'])}</small>" + (f"<br><small>{e(engine.defang(x['source']))}</small>" if x.get('source') else ''))}</table>
<h2>Reports sent</h2><table>{log(c.get('reports', []), lambda x: e(TO[x['to']] + (', reference ' + x['ref'] if x['ref'] else '')))}</table><h2>Notes</h2><table>{log([n for n in c['notes'] if not n.get('old')], lambda x: e(x['text']))}</table><h2>History</h2><table>{log(c['history'], lambda x: e(x['text']))}</table>
<p class=s>Web addresses here are written as hxxp and [.] so they cannot be opened by accident. This is a volunteer's observation of public content, not an official finding or a police report.</p></html>"""


def pack(cs, who, org, get_file):
    """ZIP with a printable report, the original evidence files and a fingerprint list."""
    out, man = io.BytesIO(), io.StringIO()
    w = csv.writer(man)
    w.writerow(["finding", "file", "size", "sha256", "added", "added_by", "source"])
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for c in cs:
            files, used = [], set()
            for e in c["evidence"]:
                data = get_file(e["file"]) if e.get("file") else None
                name = e["name"]
                while name.lower() in used:
                    name = "_" + name
                used.add(name.lower())
                safe = lambda v: "'" + v if v[:1] in "=+-@" and v else v
                w.writerow([c["ref"], safe(name) if data is not None else safe(name) + " (not stored)", e["size"], e["sha256"], e["at"], safe(e["by"]), safe(engine.defang(e.get("source") or ""))])
                if data is not None:
                    z.writestr(f"{c['ref']}/evidence/{name}", data)
                    files.append((name, f"evidence/{name}"))
            z.writestr(f"{c['ref']}/report.html", report_html(c, who, org, files))
            z.writestr(f"{c['ref']}/form-text.txt", "\ufeff" + narrative(c).replace("\n", "\r\n"))
        z.writestr("fingerprints.csv", "\ufeff" + man.getvalue())
    return out.getvalue()
