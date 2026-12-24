"""File, e-mail, lookalike-domain and screenshot (OCR) tools. Files are only read, never run."""
import email, email.policy, email.utils, hashlib, io, json, os, re, secrets, subprocess, tempfile, zipfile
from pathlib import Path

import engine, forensics, net

# ── Files ─────────────────────────────────────────────────────────────────────
MAGIC = [(b"MZ", "Windows program", {"exe", "dll", "scr", "msi", "com", "sys"}), (b"%PDF", "PDF document", {"pdf"}),
         (b"\x89PNG", "PNG image", {"png"}), (b"\xff\xd8\xff", "JPEG image", {"jpg", "jpeg"}), (b"GIF8", "GIF image", {"gif"}),
         (b"\xd0\xcf\x11\xe0", "Old Office document or installer", {"doc", "xls", "ppt", "msi", "msg"}), (b"Rar!", "RAR archive", {"rar"}),
         (b"7z\xbc\xaf", "7-Zip archive", {"7z"}), (b"L\0\0\0\x01\x14\x02\0", "Windows shortcut", {"lnk"}), (b"{\\rtf", "Rich text document", {"rtf", "doc"})]
RUNNABLE = {"exe", "scr", "msi", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta", "jar", "lnk", "pif", "com", "reg", "iso", "img", "apk", "dll"}
PERMS = {"READ_SMS": "read your SMS, including OTPs", "RECEIVE_SMS": "intercept incoming SMS and OTPs", "SEND_SMS": "send SMS from your phone",
         "BIND_ACCESSIBILITY_SERVICE": "control the screen and press buttons for you", "SYSTEM_ALERT_WINDOW": "draw fake screens over your bank app",
         "BIND_DEVICE_ADMIN": "lock or wipe the phone", "REQUEST_INSTALL_PACKAGES": "install more apps", "READ_CONTACTS": "copy your contacts",
         "CALL_PHONE": "make calls", "PROCESS_OUTGOING_CALLS": "redirect your calls", "READ_CALL_LOG": "read your call history",
         "RECORD_AUDIO": "use the microphone", "BIND_NOTIFICATION_LISTENER_SERVICE": "read all notifications", "READ_PHONE_STATE": "read phone identity",
         "FOREGROUND_SERVICE_MEDIA_PROJECTION": "record the screen", "QUERY_ALL_PACKAGES": "list your installed apps"}
STRONG = {"READ_SMS", "RECEIVE_SMS", "BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW", "BIND_DEVICE_ADMIN", "REQUEST_INSTALL_PACKAGES", "BIND_NOTIFICATION_LISTENER_SERVICE"}


def _member(z, name, cap=8_000_000):
    """Read a zip member with a hard cap, so a zip bomb cannot fill memory."""
    with z.open(name) as f:
        return f.read(cap)


def inspect_file(name, data):
    name = re.sub(r"[\x00-\x1f]", "", Path(name.replace("\\", "/")).name)[:200] or "file"
    exts = [e.strip().lower() for e in name.split(".")[1:]]
    ext = exts[-1] if exts else ""
    f = []
    def add(w, types, title, why, ev=""):
        f.append({"weight": w, "types": types, "title": title, "why": why, "evidence": ev or name, "source": "file"})
    kind = "Text or unknown data"
    for sig, k, ok in MAGIC:
        if data.startswith(sig):
            kind = k
            if ext and ext not in ok:
                add(.7 if sig == b"MZ" else .3, ["malware"], f"File says .{ext} but is really: {k}", "Disguised files are a strong sign of malware.")
            break
    if ext in RUNNABLE:
        add(.5, ["malware"], f"This file type (.{ext}) can run code", "Do not open it, even if a 'bank officer' or 'buyer' sent it.")
    if len(exts) > 1 and ext in RUNNABLE and exts[-2] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt", "mp4"}:
        add(.8, ["malware"], "Double file extension", f"Made to look like a .{exts[-2]} file.")
    if "\u202e" in name:
        add(.8, ["malware"], "Hidden character reverses the file name", "Used to disguise programs as documents.")
    out = {"name": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(), "permissions": [], "contents": []}
    text = ""
    if data.startswith(b"PK"):
        kind = "ZIP archive"
        try:
            z = zipfile.ZipFile(io.BytesIO(data))
            names = z.namelist()
            out["contents"] = names[:40]
            if "AndroidManifest.xml" in names:
                kind = "Android app (APK)"
                raw = _member(z, "AndroidManifest.xml")
                blob = raw.decode("utf-16-le", "ignore") + raw[1:].decode("utf-16-le", "ignore") + raw.decode("latin-1")
                got = [p for p in PERMS if re.search(rf"(?<![A-Z_]){p}(?![A-Z_])", blob)]
                out["permissions"] = [{"name": p, "means": PERMS[p]} for p in got]
                if ext != "apk":
                    add(.7, ["malware"], "Android app hidden under another file name", "Genuine apps are not sent this way.")
                add(.6, ["malware"], "Android app sent as a file", "Install apps only from the Play Store. If already installed: flight mode, then call the bank from another phone.")
                bad = [p for p in got if p in STRONG]
                if bad:
                    add(min(.95, .5 + .12 * len(bad)), ["malware"], "App asks for permissions used by banking malware", "It could: " + "; ".join(PERMS[p] for p in bad) + ".", ", ".join(bad))
            elif "[Content_Types].xml" in names:
                kind = "Office document"
                if any(n.lower().endswith("vbaproject.bin") for n in names):
                    add(.6, ["malware"], "Document contains macros", "Macros can run programs. Never click 'Enable content'.")
                text = " ".join(_member(z, n, 2_000_000).decode("utf-8", "ignore") for n in names if re.search(r"(?:document|sharedStrings|slide\d+)\.xml$|\.rels$", n))
                text = re.sub(r"https?://schemas\.\S+", " ", re.sub(r"</w:p>|</a:p>|</si>", "\n", text))
                links = re.findall(r'Target="(https?://[^"]+)"', text)
                text = re.sub(r"<[^>]+>", "", text) + "\n" + "\n".join(links)
            else:
                inner = [n for n in names if n.rsplit(".", 1)[-1].lower() in RUNNABLE]
                if inner:
                    add(.6, ["malware"], "Archive contains a program", "Archives are used to get past e-mail filters.", ", ".join(inner[:5]))
            if any(i.flag_bits & 1 for i in z.infolist()):
                add(.4, ["malware"], "Archive is password protected", "Sending the password in the message is a trick to avoid virus scanning.")
        except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError, ValueError, KeyError, EOFError):
            add(.2, [], "Archive is damaged or unusual", "It could not be read fully.")
    elif data.startswith(b"%PDF"):
        s = data.decode("latin-1")
        if re.search(r"/(?:JavaScript|JS)\b", s):
            add(.4, ["malware"], "PDF contains JavaScript", "Ordinary letters and invoices do not need it.")
        if "/Launch" in s:
            add(.6, ["malware"], "PDF tries to launch a program", "Ordinary documents never do this.")
        text = "\n".join(re.findall(r"/URI\s*\((.*?)\)", s)[:50])
        out["note"] = "Only links and scripts inside the PDF are checked. For the wording, take a screenshot and use the Screenshot tab."
    elif b"\0" not in data[:4000]:
        text = data[:200_000].decode("utf-8", "replace")
    out["meta"], out["notes"] = {}, []
    if kind in ("JPEG image", "PNG image", "GIF image") or data[8:12] == b"WEBP":
        out["meta"], out["notes"] = forensics.image_info(data)
        kind = "WebP image" if data[8:12] == b"WEBP" else kind
        if any("extra bytes" in n for n in out["notes"]) and re.search(rb"PK\x03\x04|Rar!|MZ.{60,200}This program", data[-min(len(data), 30_000_000):], re.S):
            add(.4, ["malware"], "Picture may have another file hidden inside", "An archive or program marker was found in the picture file.")
    else:
        out["meta"] = forensics.document_info(data)
    out["kind"] = kind
    out["text"] = text.strip()[:30_000]
    out["findings"] = f
    return out


# ── E-mail ────────────────────────────────────────────────────────────────────
def inspect_email(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8", "surrogateescape")
    m = email.message_from_bytes(raw.lstrip(), policy=email.policy.default)
    def h(n):
        try:
            return str(m.get(n) or "")
        except Exception:
            return ""
    if not (h("From") or h("Received")):
        raise ValueError("No e-mail headers found. Save the message as .eml, or copy the full headers ('Show original' in Gmail).")
    f = []
    def add(w, types, title, why, ev=""):
        f.append({"weight": w, "types": types, "title": title, "why": why, "evidence": ev[:220], "source": "email"})
    name, addr = email.utils.parseaddr(h("From"))
    dom = addr.rsplit("@", 1)[-1].lower() if "@" in addr else ""
    reply = email.utils.parseaddr(h("Reply-To"))[1].lower()
    ret = email.utils.parseaddr(h("Return-Path"))[1].lower()
    base = lambda a: engine.registrable(a.rsplit("@", 1)[-1]) if "@" in a else ""
    if reply and base(reply) != base(addr.lower()):
        add(.45, ["bec", "phishing"], "Replies go to a different address", "Your answer would reach someone other than the shown sender.", f"From {addr} → Reply-To {reply}")
    if ret and base(ret) != base(addr.lower()):
        add(.12, [], "Bounce address is on another domain", "Normal for newsletters, but worth noting.", ret)
    auth = " ".join(str(v) for v in m.get_all("Authentication-Results", []) + m.get_all("ARC-Authentication-Results", []))
    res = {}
    for k in ("spf", "dkim", "dmarc"):
        g = re.search(rf"\b{k}=(\w+)", auth, re.I)
        res[k] = g.group(1).lower() if g else "not recorded"
        if res[k] in ("fail", "softfail", "permerror"):
            add(.5 if k == "dmarc" else .35, ["phishing"], f"{k.upper()} check failed", "The mail server could not confirm the sender is genuine.", g.group(0))
    if dom:
        for x in engine.inspect_url("http://" + dom, False)["findings"]:
            if x["weight"] >= .3:
                add(x["weight"], ["phishing"], "Sender domain: " + x["title"], x["why"], dom)
        if not engine.is_official(dom):
            b = next((b for b in engine.OFFICIAL if re.search(rf"\b{b}\b", name.lower())), None)
            if b:
                add(.6, ["phishing"], f"Display name says '{b}' but the address does not belong to it", f"Official domain: {engine.OFFICIAL[b][0]}.", f"{name} <{addr}>")
    if "@" in name and name.lower().strip() != addr.lower():
        add(.5, ["phishing"], "Display name contains a different e-mail address", "Used to hide the real sender.", f"{name} <{addr}>")
    body, files = "", []
    try:
        part = m.get_body(preferencelist=("plain", "html"))
        if part:
            body = part.get_content()
            if part.get_content_type() == "text/html":
                for href, shown in re.findall(r"(?is)<a\b[^>]*href=[\"'](https?://[^\"']+)[\"'][^>]*>(.*?)</a>", body)[:60]:
                    s = re.sub(r"<[^>]+>|\s+", "", shown)
                    su, hu = engine.find_urls(s), engine.find_urls(href)
                    if su and hu and engine.registrable(su[0]["host"]) != engine.registrable(hu[0]["host"]):
                        add(.6, ["phishing"], "Link text shows one site but opens another", "Classic phishing trick.", f"shows {su[0]['host']} → opens {hu[0]['host']}")
                body = "\n".join(re.findall(r"(?i)href=[\"'](https?://[^\"']+)", body)) + "\n" + re.sub(r"(?s)<[^>]+>", " ", re.sub(r"(?is)<(style|script)\b.*?</\1>", " ", body))
        for a in m.iter_attachments():
            data = a.get_payload(decode=True) or b""
            r = inspect_file(a.get_filename() or "attachment", data[:30_000_000])
            files.append({k: r[k] for k in ("name", "kind", "size", "sha256")})
            f += r["findings"]
    except (KeyError, LookupError, ValueError, AttributeError, TypeError):
        body = body or raw.decode("utf-8", "replace")[-20_000:]
    hops = []
    for r in reversed(m.get_all("Received", [])):
        r = re.sub(r"\s+", " ", str(r))
        ip = re.search(r"\[?((?:\d{1,3}\.){3}\d{1,3})\]?", r)
        frm = re.search(r"from (\S+)", r)
        hops.append({"from": frm.group(1) if frm else "?", "ip": ip.group(1) if ip else "", "when": r.rsplit(";", 1)[-1].strip()[:60] if ";" in r else ""})
    return {"from": f"{name} <{addr}>" if name else addr, "to": h("To")[:200], "subject": h("Subject")[:300], "date": h("Date"), "reply_to": reply, "return_path": ret,
            "auth": res, "hops": hops[:25], "attachments": files, "body": body.strip()[:30_000], "findings": f}


# ── Lookalike domains ─────────────────────────────────────────────────────────
KEYS = {"a": "qwsz", "b": "vghn", "c": "xdfv", "d": "serfcx", "e": "wsdr", "f": "drtgvc", "g": "ftyhbv", "h": "gyujnb", "i": "ujko", "j": "huikmn", "k": "jiolm",
        "l": "kop", "m": "njk", "n": "bhjm", "o": "iklp", "p": "ol", "q": "wa", "r": "edft", "s": "awedxz", "t": "rfgy", "u": "yhji", "v": "cfgb", "w": "qase",
        "x": "zsdc", "y": "tghu", "z": "asx"}
GLYPH = {"o": "0", "l": "1", "i": "1", "e": "3", "a": "4", "s": "5", "m": "rn", "w": "vv", "g": "q", "b": "8"}


def lookalikes(domain):
    domain = engine.registrable(engine.clean_host(domain))
    name, _, tld = domain.partition(".")
    if len(name) < 2 or not tld:
        raise ValueError("Enter a full domain such as dbs.com.sg")
    v = {}
    def add(n, why, t=tld):
        d = f"{n}.{t}"
        if d != domain and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", n):
            v.setdefault(d, why)
    for w in ("login", "secure", "verify", "sg", "online", "support", "update", "bank", "alert", "refund", "pay", "help"):
        for t in ("com", "top", "xyz", "online"):
            add(f"{name}-{w}", "added word", t)
        add(f"{w}-{name}", "added word", "com")
        add(f"{name}{w}", "added word", "com")
    for t in ("com", "net", "org", "co", "info", "online", "site", "top", "xyz", "shop", "vip", "cc", "live", "app", "sg", "com.sg", "icu", "click"):
        add(name, "different ending", t)
    for i, c in enumerate(name):
        if c in GLYPH:
            add(name[:i] + GLYPH[c] + name[i + 1:], "lookalike character")
            add(name[:i] + GLYPH[c] + name[i + 1:], "lookalike character", "com")
        if len(name) > 3:
            add(name[:i] + name[i + 1:], "missing letter")
        add(name[:i] + c + name[i:], "doubled letter")
        if i + 1 < len(name):
            add(name[:i] + name[i + 1] + c + name[i + 2:], "swapped letters")
        for k in KEYS.get(c, ""):
            add(name[:i] + k + name[i + 1:], "neighbouring key")
    return list(v.items())[:260]


def hunt(domain, feeds):
    cands = lookalikes(domain)
    def check(item):
        d, why = item
        ips = net.public_ips(d, 80)
        return {"domain": d, "why": why, "ips": ips[:3], "feeds": feeds.match(d)} if ips else None
    with net.cf.ThreadPoolExecutor(40) as pool:
        live = [r for r in pool.map(check, cands) if r]
    def age(r):
        try:
            r["registered"] = net.rdap(r["domain"])["registered"]
        except net.NetError:
            r["registered"] = ""
        return r
    list(net.POOL.map(age, live[:25]))
    live.sort(key=lambda r: (not r["feeds"], "" if not r.get("registered") else "".join(chr(255 - ord(c)) for c in r["registered"])))
    return {"checked": len(cands), "live": live}


# ── Screenshot text (OCR built into Windows 10/11) ────────────────────────────
def ocr(png, tmp):
    if not png.startswith((b"\x89PNG", b"\xff\xd8\xff")):
        raise ValueError("Unsupported image.")
    tmp = Path(tmp)
    tmp.mkdir(parents=True, exist_ok=True)
    p = tmp / f"{secrets.token_hex(8)}.img"
    p.write_bytes(png)
    try:
        ps = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        r = subprocess.run([str(ps), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(Path(__file__).with_name("ocr.ps1")), str(p)],
                           capture_output=True, timeout=45, creationflags=0x08000000)
        try:
            d = json.loads(r.stdout.decode("utf-8-sig", "replace").strip())
        except ValueError:
            raise ValueError("Windows text recognition is not available on this PC. Type or paste the text instead.") from None
        if d.get("error"):
            raise ValueError(d["error"])
        return d
    except subprocess.TimeoutExpired:
        raise ValueError("Reading the screenshot took too long. Try a smaller crop.") from None
    finally:
        p.unlink(missing_ok=True)
