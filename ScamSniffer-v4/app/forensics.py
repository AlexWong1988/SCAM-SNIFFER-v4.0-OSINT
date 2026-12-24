"""Forensic tools: picture and document metadata, web-page capture, page identifiers,
IP ownership, web archive, public Telegram channels and layered decoding.

Everything here only observes. Nothing is submitted, joined, executed or logged in to."""
import base64, binascii, concurrent.futures as cf, datetime as dt, hashlib, html, io, json, os, re, shutil, struct, subprocess, tempfile, urllib.parse, zipfile, zlib
from pathlib import Path

import engine, net

sha = lambda b: hashlib.sha256(b).hexdigest()


# ── Picture metadata ──────────────────────────────────────────────────────────
TAGS = {0x010E: "Description", 0x010F: "Camera maker", 0x0110: "Camera model", 0x0131: "Software", 0x0132: "Modified", 0x013B: "Author", 0x8298: "Copyright",
        0x9003: "Taken", 0x9004: "Digitised", 0x9286: "Comment", 0xA434: "Lens", 0xA420: "Image ID"}


def _exif(t):
    """Small EXIF/TIFF reader. Returns readable tags and GPS position."""
    out = {}
    e = {b"II": "<", b"MM": ">"}.get(t[:2])
    if not e:
        return out
    size = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}

    def ifd(off):
        res = {}
        if not 0 < off <= len(t) - 2:
            return res
        for i in range(min(struct.unpack_from(e + "H", t, off)[0], 200)):
            p = off + 2 + 12 * i
            if p + 12 > len(t):
                break
            tag, typ, n = struct.unpack_from(e + "HHI", t, p)
            ln = size.get(typ, 0) * n
            if not ln or ln > 65536:
                continue
            q = p + 8 if ln <= 4 else struct.unpack_from(e + "I", t, p + 8)[0]
            raw = t[q:q + ln]
            if len(raw) < ln:
                continue
            if typ in (3, 4):
                res[tag] = struct.unpack(e + ("H" if typ == 3 else "I") * n, raw)
            elif typ == 5:
                v = struct.unpack(e + "II" * n, raw)
                res[tag] = [a / b if b else 0 for a, b in zip(v[::2], v[1::2])]
            else:
                res[tag] = raw
        return res
    main = ifd(struct.unpack_from(e + "I", t, 4)[0]) if len(t) >= 8 else {}
    sub = ifd(main[0x8769][0]) if isinstance(main.get(0x8769), tuple) else {}
    gps = ifd(main[0x8825][0]) if isinstance(main.get(0x8825), tuple) else {}
    for tag, name in TAGS.items():
        v = sub.get(tag, main.get(tag))
        if isinstance(v, bytes):
            s = re.sub(rb"^(?:ASCII|UNICODE)\0+", b"", v).split(b"\0")[0].decode("utf-8", "replace").strip()
            if s:
                out[name] = s[:300]
    try:
        deg = lambda k: gps[k][0] + gps[k][1] / 60 + gps[k][2] / 3600
        lat, lon = deg(2) * (-1 if gps[1][:1] == b"S" else 1), deg(4) * (-1 if gps[3][:1] == b"W" else 1)
        if lat or lon:
            out["GPS position"] = f"{lat:.6f}, {lon:.6f}"
    except (KeyError, IndexError, TypeError):
        pass
    return out


def image_info(data):
    """Metadata, hidden trailing data and editing/AI traces for JPEG, PNG, WebP and GIF."""
    m, notes, end = {}, [], None
    if data.startswith(b"\xff\xd8"):
        i = 2
        while i + 4 <= len(data) and data[i] == 0xFF:
            k, n = data[i + 1], struct.unpack_from(">H", data, i + 2)[0]
            seg = data[i + 4:i + 2 + n]
            if k == 0xE1 and seg.startswith(b"Exif\0\0"):
                m.update(_exif(seg[6:]))
            elif k == 0xFE:
                m["Comment"] = seg.decode("utf-8", "replace")[:300]
            elif k in (0xC0, 0xC1, 0xC2) and len(seg) >= 5:
                h, w = struct.unpack_from(">HH", seg, 1)
                m["Size"] = f"{w} × {h}"
            if k == 0xDA:
                break
            i += 2 + n
        end = data.rfind(b"\xff\xd9")
        end = end + 2 if end > 0 else None
    elif data.startswith(b"\x89PNG"):
        i = 8
        while i + 12 <= len(data):
            n, k = struct.unpack_from(">I4s", data, i)
            seg = data[i + 8:i + 8 + n]
            if k == b"IHDR" and n >= 8:
                m["Size"] = "%d × %d" % struct.unpack_from(">II", seg)
            elif k in (b"tEXt", b"iTXt", b"zTXt"):
                name, _, val = seg.partition(b"\0")
                if k == b"zTXt":
                    try:
                        val = zlib.decompressobj().decompress(val[1:], 20000)
                    except zlib.error:
                        val = b""
                m[name.decode("latin-1")[:40] or "Text"] = val.strip(b"\0").decode("utf-8", "replace")[:300]
            elif k == b"eXIf":
                m.update(_exif(seg))
            i += 12 + n
            if k == b"IEND":
                end = i
                break
    elif data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        i = data.find(b"EXIF")
        if i > 0:
            m.update(_exif(data[i + 8:].removeprefix(b"Exif\0\0")))
    if end and len(data) - end > 64:
        notes.append(f"{len(data) - end:,} extra bytes after the end of the picture. Files are sometimes hidden this way, though some phones add their own data.")
    head = data[:400_000]
    for pat, name in ((rb"xmp:CreatorTool[=>\"']+([^<\"']{2,80})", "Creator tool"), (rb"photoshop:DateCreated[=>\"']+([^<\"']{4,40})", "Photoshop date")):
        g = re.search(pat, head)
        if g:
            m[name] = g.group(1).decode("utf-8", "replace")
    if re.search(rb"trainedAlgorithmicMedia|compositeWithTrainedAlgorithmicMedia", data):
        notes.append("The file declares that it was made or edited with AI.")
    elif re.search(rb"c2pa|jumb", head):
        notes.append("Contains Content Credentials (C2PA). View them at contentcredentials.org/verify.")
    if "parameters" in m or "prompt" in m or "workflow" in m:
        notes.append("Contains AI image-generator settings.")
    if re.search(r"photoshop|gimp|canva|picsart|snapseed|lightroom|pixlr|facetune", " ".join(map(str, m.values())), re.I):
        notes.append("Saved by editing software. That is common and does not prove the picture is fake.")
    if not set(m) - {"Size"}:
        notes.append("No camera metadata. Normal for screenshots and for pictures sent by WhatsApp, Telegram or Facebook, which remove it.")
    return m, notes


# ── Document metadata ─────────────────────────────────────────────────────────
def document_info(data):
    m = {}
    if data.startswith(b"%PDF"):
        for k in ("Title", "Author", "Creator", "Producer", "CreationDate", "ModDate", "Company"):
            g = re.search(rb"/" + k.encode() + rb"\s*(?:\(((?:\\.|[^\\)]){1,300})\)|<([0-9A-Fa-f\s]{4,600})>)", data)
            if not g:
                continue
            v = re.sub(rb"\\([()\\])", rb"\1", g.group(1)) if g.group(1) is not None else binascii.unhexlify(re.sub(rb"\s", b"", g.group(2))[:len(re.sub(rb"\s", b"", g.group(2))) // 2 * 2])
            s = (v[2:].decode("utf-16-be", "replace") if v.startswith(b"\xfe\xff") else v.decode("utf-8", "replace")).strip()
            d = re.match(r"D:(\d{4})(\d\d)(\d\d)(\d\d)?(\d\d)?", s)
            m[k] = f"{d[1]}-{d[2]}-{d[3]} {d[4] or '00'}:{d[5] or '00'}" if d else s[:200]
    elif data.startswith(b"PK"):
        try:
            z = zipfile.ZipFile(io.BytesIO(data))
            for f in ("docProps/core.xml", "docProps/app.xml"):
                if f in z.namelist():
                    with z.open(f) as fh:
                        x = fh.read(200_000).decode("utf-8", "replace")
                    for tag, name in (("dc:title", "Title"), ("dc:creator", "Author"), ("cp:lastModifiedBy", "Last edited by"), ("dcterms:created", "Created"), ("dcterms:modified", "Modified"), ("Application", "Program"), ("Company", "Company"), ("Template", "Template")):
                        g = re.search(rf"<{tag}\b[^>]*>([^<]+)</{tag}>", x)
                        if g:
                            m[name] = html.unescape(g[1])[:200]
        except (zipfile.BadZipFile, RuntimeError, OSError, ValueError, NotImplementedError):
            pass
    return m


# ── Identifiers inside a page (link sites run by the same people) ─────────────
IDS = [("Google Analytics", r"\b(G-[A-Z0-9]{8,12}|UA-\d{5,10}-\d{1,3})\b"), ("Google Tag Manager", r"\b(GTM-[A-Z0-9]{5,9})\b"), ("Google Ads", r"\b(AW-\d{8,12})\b"),
       ("AdSense", r"\b(ca-pub-\d{12,18})\b"), ("Meta Pixel", r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,18})"), ("TikTok Pixel", r"ttq\.load\(\s*['\"]([A-Z0-9]{15,25})"),
       ("Yandex Metrica", r"\bym\(\s*(\d{6,10})\s*,"), ("Hotjar", r"hjid\s*[:=]\s*(\d{5,9})"), ("Tawk.to chat", r"embed\.tawk\.to/([0-9a-f]{20,28})"), ("Telegram bot token", r"\b(\d{8,10}:AA[\w-]{33})\b")]


def page_intel(url, body):
    text = body.decode("utf-8", "replace")
    host = urllib.parse.urlsplit(url).hostname or ""
    ids = [{"kind": n, "value": v} for n, rx in IDS for v in list(dict.fromkeys(re.findall(rx, text)))[:5]]
    links = [html.unescape(x) for x in re.findall(r"(?:href|src|action)\s*=\s*[\"']([^\"'<>\s]{4,500})", text, re.I)]
    hosts, contacts = {}, []
    for l in links:
        try:
            s = urllib.parse.urlsplit(urllib.parse.urljoin(url, l))
        except ValueError:
            continue
        if s.scheme in ("tel", "mailto", "whatsapp", "tg"):
            contacts.append(l[:120])
        elif s.hostname in ("t.me", "wa.me", "api.whatsapp.com", "chat.whatsapp.com", "line.me", "m.me", "discord.gg"):
            contacts.append(s.geturl()[:160])
        elif s.hostname and engine.registrable(s.hostname) != engine.registrable(host):
            hosts[s.hostname] = hosts.get(s.hostname, 0) + 1
    forms = [urllib.parse.urljoin(url, html.unescape(a)) for a in re.findall(r"<form\b[^>]*\baction\s*=\s*[\"']([^\"']+)", text, re.I)]
    return {"ids": ids, "contacts": list(dict.fromkeys(contacts))[:25], "hosts": [h for h, _ in sorted(hosts.items(), key=lambda x: -x[1])][:25],
            "forms": list(dict.fromkeys(forms))[:10], "sha256": sha(body), "copied_from": (re.findall(r"saved from url=\(\d+\)(\S+)", text) or [""])[0][:200]}


# ── IP address and archive ────────────────────────────────────────────────────
def ip_info(ip):
    import ipaddress, socket
    ip = str(ipaddress.ip_address(ip.strip()))
    if not net.is_public(ip):
        raise ValueError("That is a private or reserved address, so it has no public owner.")
    d = net.get_json(f"https://rdap.org/ip/{ip}")
    abuse = org = None
    def walk(ents):
        nonlocal abuse, org
        for e in ents or []:
            v = (e.get("vcardArray") or [None, []])[1] or []
            if "abuse" in (e.get("roles") or []):
                abuse = abuse or next((str(i[3]) for i in v if i[0] == "email"), None)
            if "registrant" in (e.get("roles") or []):
                org = org or next((str(i[3]) for i in v if i[0] == "fn"), None)
            walk(e.get("entities"))
    walk(d.get("entities"))
    try:
        name = socket.gethostbyaddr(ip)[0]
    except OSError:
        name = ""
    return {"ip": ip, "network": d.get("name"), "owner": org, "range": f"{d.get('startAddress')} – {d.get('endAddress')}", "country": d.get("country"), "abuse_email": abuse, "reverse": name}


def wayback(url):
    d = net.get_json("https://archive.org/wayback/available?url=" + urllib.parse.quote(url, safe=""))
    c = (d.get("archived_snapshots") or {}).get("closest")
    if not c:
        return None
    t = c["timestamp"]
    return {"url": re.sub(r"^http:", "https:", c["url"]), "date": f"{t[:4]}-{t[4:6]}-{t[6:8]}"}


# ── Public Telegram channel (the web preview Telegram itself publishes) ───────
def telegram(name):
    m = re.search(r"(?:t(?:elegram)?\.me/(?:s/)?|@|^)([A-Za-z]\w{3,31})/?$", name.strip().split("?")[0])
    if not m:
        raise ValueError("Enter a public Telegram name such as @channel. Private invite links have no public page.")
    name = m[1]
    strip = lambda s: html.unescape(re.sub(r"<[^>]+>", "", re.sub(r"<br\s*/?>", "\n", s))).strip()
    H = {"User-Agent": net.BROWSER_UA}
    page = net.get(f"https://t.me/s/{name}", headers=H).decode("utf-8", "replace")
    one = lambda rx, p: strip(g[1]) if (g := re.search(rx, p, re.S)) else ""
    posts = []
    for blk in page.split('class="tgme_widget_message_wrap')[1:]:
        t = one(r'tgme_widget_message_text[^>]*>(.*?)</div>', blk)
        d = re.search(r'<time[^>]+datetime="([^"]+)"', blk)
        u = re.search(r'data-post="([^"]+)"', blk)
        posts.append({"text": t[:2000], "at": d[1][:16].replace("T", " ") if d else "", "url": f"https://t.me/{u[1]}" if u else ""})
    kind, title, about = "Channel", one(r'tgme_channel_info_header_title[^>]*>(.*?)</div>', page), one(r'tgme_channel_info_description[^>]*>(.*?)</div>', page)
    counters = {strip(b): strip(a) for a, b in re.findall(r'counter_value">(.*?)</span>\s*<span class="counter_type">(.*?)</span>', page)}
    if not title:
        page = net.get(f"https://t.me/{name}", headers=H).decode("utf-8", "replace")
        title, about, extra = one(r'tgme_page_title[^>]*>(.*?)</div>', page), one(r'tgme_page_description[^>]*>(.*?)</div>', page), one(r'tgme_page_extra[^>]*>(.*?)</div>', page)
        if not title:
            raise ValueError(f"@{name} has no public page. It may not exist, or it was removed.")
        counters = {"Shown as": extra} if extra else {}
        kind = "Group" if "member" in extra else "Channel" if "subscriber" in extra else "Bot" if name.lower().endswith("bot") else "User or private account"
    return {"name": "@" + name, "kind": kind, "title": title, "about": about, "counters": counters, "posts": posts[::-1][:20], "url": f"https://t.me/{name}"}


# ── Layered decoding ──────────────────────────────────────────────────────────
WRAP = {"l.facebook.com": "u", "lm.facebook.com": "u", "l.instagram.com": "u", "www.google.com": "q", "google.com": "q", "www.google.com.sg": "q", "out.reddit.com": "url", "slack-redir.net": "url",
        "www.youtube.com": "q", "away.vk.com": "to", "www.bing.com": "url"}


def decode(text):
    """Undo common wrappers and encodings, one layer at a time, showing each step."""
    steps, cur = [], text.strip()
    printable = lambda s: s and sum(c.isprintable() or c in "\r\n\t" for c in s) / len(s) > .95
    for _ in range(8):
        nxt = how = None
        s = urllib.parse.urlsplit(cur) if re.match(r"https?://\S+$", cur) else None
        if s:
            q = urllib.parse.parse_qs(s.query)
            key = "url" if (s.hostname or "").endswith("safelinks.protection.outlook.com") else WRAP.get(s.hostname or "")
            if key and q.get(key, [""])[0].startswith("http"):
                nxt, how = q[key][0], f"Removed {s.hostname} wrapper"
        if not nxt and re.search(r"%[0-9A-Fa-f]{2}", cur) and (v := urllib.parse.unquote(cur)) != cur:
            nxt, how = v, "URL decoding"
        if not nxt and re.search(r"&(?:#\d+|#x[0-9a-f]+|[a-z]{2,8});", cur, re.I) and (v := html.unescape(cur)) != cur:
            nxt, how = v, "HTML decoding"
        if not nxt and re.search(r"\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}", cur):
            nxt, how = re.sub(r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})", lambda m: chr(int(m[1] or m[2], 16)), cur), "Escape sequences"
        flat = re.sub(r"\s", "", cur)
        if not nxt and re.fullmatch(r"(?:[0-9a-fA-F]{2}){6,}", flat) and not flat.isdigit():
            v = bytes.fromhex(flat).decode("utf-8", "replace")
            nxt, how = (v, "Hexadecimal") if printable(v) else (None, None)
        if not nxt and re.fullmatch(r"[A-Za-z0-9+/_-]{12,}={0,2}", flat):
            try:
                v = base64.b64decode(flat.replace("-", "+").replace("_", "/") + "=" * (-len(flat) % 4)).decode("utf-8")
                nxt, how = (v, "Base64") if printable(v) else (None, None)
            except ValueError:
                pass
        if not nxt and re.fullmatch(r"\d{10}|\d{13}", cur):
            t = dt.datetime.fromtimestamp(int(cur[:10]), dt.timezone(dt.timedelta(hours=8)))
            nxt, how = f"{t:%d %b %Y %H:%M:%S} (Singapore time)", "Unix timestamp"
        if not nxt or nxt == cur:
            break
        steps.append({"how": how, "text": nxt[:20_000]})
        cur = nxt
    return {"steps": steps, "text": cur[:20_000]}


# ── Text similarity (spots the same script used again) ────────────────────────
def shingles(t):
    t = re.sub(r"https?://\S+|\+?\d[\d ,.-]{4,}\d", " ", engine.normalise(t).lower())
    w = re.findall(r"[^\W_]+", t)
    cjk = "".join(re.findall(r"[\u4e00-\u9fff]", t))
    return {" ".join(w[i:i + 3]) for i in range(len(w) - 2)} | {cjk[i:i + 4] for i in range(len(cjk) - 3)}


def similarity(a, b):
    a, b = shingles(a), shingles(b)
    return round(100 * len(a & b) / min(len(a), len(b))) if min(len(a), len(b)) >= 5 else 0


def hamming(a, b):
    try:
        return bin(int(a, 16) ^ int(b, 16)).count("1")
    except (TypeError, ValueError):
        return 99


# ── Web page capture ──────────────────────────────────────────────────────────
def edge():
    for b in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"), os.environ.get("LocalAppData")):
        for q in ("Microsoft/Edge/Application/msedge.exe", "Google/Chrome/Application/chrome.exe"):
            if b and (Path(b) / q).exists():
                return str(Path(b) / q)


def screenshot(url, tmp):
    """Picture of the page from a throw-away browser profile that cannot reach this PC or its network."""
    exe = edge()
    if not exe:
        raise net.NetError("Microsoft Edge or Chrome was not found")
    Path(tmp).mkdir(parents=True, exist_ok=True)
    d = Path(tempfile.mkdtemp(dir=tmp, prefix="shot-"))
    blocked = ["localhost", "*.local", "127.*", "10.*", "192.168.*", "169.254.*", "[::1]", "0.0.0.0"] + [f"172.{i}.*" for i in range(16, 32)]
    p = subprocess.Popen([exe, "--headless=new", "--disable-gpu", "--no-first-run", "--disable-extensions", "--disable-sync", "--mute-audio", "--hide-scrollbars", "--deny-permission-prompts",
                          f"--user-data-dir={d / 'p'}", "--window-size=1280,2200", "--virtual-time-budget=9000", "--timeout=20000",
                          "--host-resolver-rules=" + ", ".join(f"MAP {b} ~NOTFOUND" for b in blocked), f"--screenshot={d / 's.png'}", url],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=0x08000000)
    try:
        try:
            p.wait(35)
        except subprocess.TimeoutExpired:
            subprocess.run([os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "taskkill.exe"), "/T", "/F", "/PID", str(p.pid)], capture_output=True, creationflags=0x08000000)
        f = d / "s.png"
        if not f.exists() or f.stat().st_size < 500:
            raise net.NetError("the browser could not take a picture of this page")
        return f.read_bytes()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def capture(url, tmp, with_picture=True):
    """Preserve a page: picture, source, server reply, address and certificate, each with a fingerprint."""
    start = dt.datetime.now(dt.timezone.utc)
    v = net.visit(url, keep=True)
    body, headers = v.pop("_body", None), v.pop("_headers", [])
    if body is None and not any(isinstance(c.get("status"), int) for c in v["chain"]):
        raise net.NetError(v["chain"][-1].get("note") or "the page could not be opened")
    final = v["final"]
    s = urllib.parse.urlsplit(final)
    with cf.ThreadPoolExecutor(3) as pool:
        pic = pool.submit(screenshot, final, tmp) if with_picture else None
        cert = pool.submit(net.certificate, s.hostname) if s.scheme == "https" else None
        rd = pool.submit(net.rdap, s.hostname)
        files, errors = [], {}
        if pic:
            try:
                files.append(("page.png", pic.result()))
            except net.NetError as e:
                errors["picture"] = str(e)
        try:
            reg = rd.result()
        except net.NetError as e:
            reg = {"error": str(e)}
        crt = cert.result() if cert else None
    if body:
        files.append(("page-source.txt", body))  # .txt so that nobody opens it as a live page
    intel = page_intel(final, body) if body else None
    rec = {"requested": url, "final_url": final, "captured_utc": f"{start:%Y-%m-%d %H:%M:%S}", "captured_singapore": f"{start.astimezone(dt.timezone(dt.timedelta(hours=8))):%Y-%m-%d %H:%M:%S}",
           "path": v["chain"], "server_headers": [list(h) for h in headers][:60], "certificate": crt, "registration": reg, "identifiers": intel, "files_sha256": {n: sha(b) for n, b in files}, "tool": "Scam Sniffer 4.1"}
    files.append(("capture-record.json", json.dumps(rec, indent=2, ensure_ascii=False).encode()))
    return {"files": files, "record": rec, "page": v.get("page"), "findings": v["findings"], "errors": errors}
