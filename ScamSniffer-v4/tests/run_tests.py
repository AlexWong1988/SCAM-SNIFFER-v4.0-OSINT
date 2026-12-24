"""Run:  runtime\\python.exe tests\\run_tests.py    (offline, uses a temporary data folder)"""
import base64, http.client, io, json, os, re, shutil, sqlite3, subprocess, sys, tempfile, threading, time, unittest, urllib.parse, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "app"))
import engine, forensics, net, osint, reporting, tools, vault

SCAMS = {
    "phishing": ["DBS: Your account has been suspended. Verify now at https://dbs-secure.top/login or it will be terminated within 24 hours",
                 "SingPost: Your parcel delivery failed due to incomplete address. Pay redelivery fee at http://singpost-sg.icu/pay",
                 "您的账户异常已被冻结，请点击以下链接验证 http://uob-sg.xyz"],
    "goi": ["This is Inspector Tan from Singapore Police Force. You are involved in money laundering. Transfer your savings to a safe account for investigation."],
    "job": ["Hi I am Amy from HR. Earn $300 daily part-time, just like YouTube videos. No experience needed. Telegram @amyhr88"],
    "investment": ["Join our crypto trading group, guaranteed 30% profit weekly, my mentor teaches you. Deposit USDT to start"],
    "friend": ["Hey guess who? I changed my number, save my new number. Can you lend me $500 urgent"],
    "malware": ["Please download the cleaning service app cleaner.apk and turn off Play Protect to book"],
    "loan": ["Fast cash loan approved, low interest, whatsapp 91234567"],
    "sextortion": ["I have your nude video recording. Pay 1000 or I will send to all your contacts and family"],
    "bec": ["Please note our bank has changed. Kindly remit to the new bank account details attached, urgent"],
    "prize": ["Congratulations! You have won $5000 cash prize in the Shopee lucky draw, claim now"],
    "mule": ["Rent your bank account to us, paid $800 monthly cash"],
    "service": ["Your NTUC insurance policy will be auto-renewed and $399 will be deducted, call to cancel"],
}
GENUINE = ["DBS will never ask you to share your OTP or click a link to log in. If unsure, call 1800 339 6963.",
           "Hi mum, reaching home at 7pm. Want me to buy dinner? Can pay you back tomorrow.",
           "Your OTP is 482913 for DBS login. Do not share this code with anyone.",
           "Your Shopee parcel SPXSG0123 will be delivered today between 2pm and 5pm. Track in the Shopee app.",
           "Your appointment at ICA is on 3 Jan 10am. Bring your passport. See https://www.ica.gov.sg for details.",
           "Shall we meet at Blk 123 Ang Mo Kio at 7? Call me at 98765432 when you reach.",
           "You have made a PayNow transfer of $50.00 to JOHN TAN on 24 Dec. If unauthorised, call 1800 339 6963.",
           "Reminder: your dental appointment is tomorrow at 3pm. Reply YES to confirm."]


class Engine(unittest.TestCase):
    def test_scams_flagged(self):
        for t, msgs in SCAMS.items():
            for m in msgs:
                r = engine.assess(m)
                self.assertGreaterEqual(r["score"], 35, m)
                self.assertIn(t, [x["key"] for x in r["types"]], m)

    def test_genuine_not_flagged(self):
        for m in GENUINE:
            r = engine.assess(m)
            self.assertLess(r["score"], 35, (m, [f["title"] for f in r["findings"]]))

    def test_urls(self):
        t = lambda u: " ".join(f["title"] for f in engine.inspect_url(u)["findings"])
        self.assertIn("Pretends to be a .gov.sg", t("https://singpass.gov.sg.login-verify.com/a"))
        self.assertIn("after an @ sign", t("http://dbs.com.sg@evil.ru"))
        self.assertIn("ocbc", t("https://0cbc.com"))
        for ok in ("https://www.dbs.com.sg/x", "https://pineapple.com", "https://www.cpf.gov.sg"):
            self.assertEqual(t(ok), "")
        self.assertFalse(engine.is_official("dbs.com.sg.evil.com"))

    def test_extract_and_defang(self):
        ind, _ = engine.extract(engine.normalise("hxxps://bad[.]top/x call +65 9123 4567 or t.me/scam_guy, UOB 123-456-789-0, a@b.com"))
        self.assertEqual(ind["domain"], ["bad.top"]); self.assertEqual(ind["phone"], ["+6591234567"])
        self.assertEqual(ind["telegram"], ["@scam_guy"]); self.assertEqual(ind["bank"], ["1234567890"])
        self.assertEqual(engine.defang("http://a.com"), "hxxp://a[.]com")

    def test_redact_and_wallets(self):
        t, n = engine.redact("S1234567D 4111 1111 1111 1111 91234567 OTP is 123456 a@b.com")
        for s in ("1234567D", "4111 1111", "91234567", "123456 ", "a@b.com"): self.assertNotIn(s, t)
        self.assertTrue(engine.inspect_wallet("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t")["valid"])
        self.assertFalse(engine.inspect_wallet("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u")["valid"])

    def test_long_input_is_fast(self):
        for blob in ("pay transfer deposit account " * 2000, "a." * 30000, "1 " * 30000, "x@" * 30000, "send " * 12000, "earn $5 " * 7500, "http://" * 8500):
            t = time.time(); engine.assess(blob[:60000]); self.assertLess(time.time() - t, 6, blob[:20])


class Files(unittest.TestCase):
    def test_apk_and_disguise(self):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z: z.writestr("AndroidManifest.xml", "\0".join("android.permission.READ_SMS android.permission.BIND_ACCESSIBILITY_SERVICE") + "\0")
        r = tools.inspect_file("bank.apk", b.getvalue())
        self.assertEqual({p["name"] for p in r["permissions"]}, {"READ_SMS", "BIND_ACCESSIBILITY_SERVICE"})
        self.assertIn("Double file extension", [f["title"] for f in tools.inspect_file("invoice.pdf.exe", b"MZ..")["findings"]])

    def test_email(self):
        raw = (b"From: DBS Bank <alert@secure-mail.top>\nReply-To: x@gmail.com\nTo: me@x.com\nSubject: Account suspended\nAuthentication-Results: mx; spf=fail; dkim=none; dmarc=fail\n"
               b"Received: from evil (1.2.3.4) by mx; Mon, 1 Dec 2026 10:00:00 +0800\nContent-Type: text/html\n\n<a href=\"http://evil.top/x\">www.dbs.com.sg</a>")
        t = " ".join(f["title"] for f in tools.inspect_email(raw)["findings"])
        for s in ("Replies go to a different", "DMARC check failed", "Display name says 'dbs'", "Link text shows one site"): self.assertIn(s, t)

    def test_private_addresses_blocked(self):
        for ip in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "::1", "::ffff:127.0.0.1", "100.64.0.1", "0.0.0.0"): self.assertFalse(net.is_public(ip), ip)
        self.assertTrue(net.is_public("8.8.8.8"))
        for u in ("http://127.0.0.1/", "http://localhost/", "http://2130706433/", "http://[::1]/"): self.assertNotIn(200, [c["status"] for c in net.visit(u)["chain"]])


class Concurrency(unittest.TestCase):
    def test_threads_never_mix_results(self):
        v = vault.Vault(tempfile.mkdtemp()); v.setup("alex", "Alex", "correct horse 9"); uid = v.db.execute("SELECT id FROM users").fetchone()["id"]; bad, stop = [], time.time() + 3
        def read():
            while time.time() < stop:
                try:
                    if v.user(uid)["username"] != "alex": bad.append("wrong row")
                    sum(r["n"] for r in v.all("osint").values())
                except Exception as e: bad.append(repr(e))
        def write(k):
            i = 0
            while time.time() < stop: v.put("osint", f"{k}-{i % 500}", {"n": i}); i += 1
        ts = [threading.Thread(target=read) for _ in range(6)] + [threading.Thread(target=write, args=(k,)) for k in range(2)]
        [t.start() for t in ts]; [t.join() for t in ts]; v.close(); self.assertEqual(bad[:3], [])


class Forensics(unittest.TestCase):
    def test_guardian_form(self):
        c = {"link": "https://www.facebook.com/ads/?id=1&utm=x", "account": "Rich SG", "channel": "Facebook", "type": "job", "seen": "2026-12-24T10:00", "summary": "", "evidence": [],
             "text": "Join https://t.me/richsg or https://wa.me/6591234567 or http://pay.top/a?b=c#d and https://www.carousell.sg/p/1 mail a@pay.top https://www.dbs.com.sg",
             "assessment": {"indicators": {"telegram": ["@richsg"], "phone": ["+6591234567", "+6581112222"], "email": ["a@pay.top"], "domain": ["pay.top"]}}}
        w = {x["label"]: x["values"] for x in reporting.guardian_form(c)["where"]}
        self.assertEqual(w, {"Facebook": ["https://www.facebook.com/ads/?id=1&utm=x", "Rich SG"], "Telegram": ["https://t.me/richsg"], "WhatsApp": ["+6591234567"], "Website": ["http://pay.top/a?b=c#d"],
                             "Others": ["Carousell: https://www.carousell.sg/p/1"], "Email Address": ["a@pay.top"], reporting.PHONES: ["+6581112222"]})

    def test_metadata(self):
        import struct
        def tiff():
            gps, exif = 8 + 2 + 12 * 3 + 4, 0
            data = struct.pack("<H", 3) + struct.pack("<HHII", 0x010F, 2, 6, 200) + struct.pack("<HHII", 0x0131, 2, 10, 210) + struct.pack("<HHII", 0x8825, 4, 1, gps) + b"\0" * 4
            g = struct.pack("<H", 4) + struct.pack("<HHI4s", 1, 2, 2, b"N\0\0\0") + struct.pack("<HHII", 2, 5, 3, 230) + struct.pack("<HHI4s", 3, 2, 2, b"E\0\0\0") + struct.pack("<HHII", 4, 5, 3, 260)
            b = bytearray((b"II*\0" + struct.pack("<I", 8) + data + g).ljust(300, b"\0"))
            b[200:206], b[210:220] = b"Apple\0", b"Photoshop\0"
            b[230:254], b[260:284] = struct.pack("<6I", 1, 1, 17, 1, 0, 1), struct.pack("<6I", 103, 1, 51, 1, 0, 1)
            return bytes(b)
        seg = b"Exif\0\0" + tiff()
        m, notes = forensics.image_info(b"\xff\xd8\xff\xe1" + struct.pack(">H", len(seg) + 2) + seg + b"\xff\xda\0\2\xff\xd9" + b"PK\x03\x04" * 40)
        self.assertEqual((m["Camera maker"], m["GPS position"]), ("Apple", "1.283333, 103.850000")); self.assertTrue(any("extra bytes" in n for n in notes)); self.assertTrue(any("editing software" in n for n in notes))
        self.assertEqual(forensics.document_info(b"%PDF-1.4 /Author (Tan \\(HR\\)) /CreationDate (D:20261201103000+08'00')"), {"Author": "Tan (HR)", "CreationDate": "2026-12-01 10:30"})
        for junk in (b"\xff\xd8\xff\xe1\xff\xff", b"\x89PNG\r\n\x1a\n\xff\xff\xff\xffIHDR", b"%PDF /Author <FEFF0>", b"\xff\xd8\xff\xe1\0\x20Exif\0\0II*\0\xff\xff\xff\xff"): tools.inspect_file("x", junk)

    def test_text_tools(self):
        self.assertEqual(forensics.decode("https://l.facebook.com/l.php?u=https%3A%2F%2Fevil.top%2Fa")["text"], "https://evil.top/a")
        self.assertEqual(forensics.decode("aHR0cDovL2V2aWwudG9wL2xvZ2lu")["text"], "http://evil.top/login"); self.assertEqual(forensics.decode("hello there")["steps"], [])
        a = "Earn $300 daily just like videos on YouTube, contact Amy at 91234567 to start your first task today"
        self.assertGreater(forensics.similarity(a, a.replace("Amy", "Ben").replace("300", "500")), 60); self.assertLess(forensics.similarity(a, GENUINE[0]), 20)
        i = forensics.page_intel("https://evil.top/", b"<form action='https://collect.icu/p'><a href='https://wa.me/6591234567'>x</a><script>fbq('init', '123456789012345')</script> G-ABCD123456")
        self.assertEqual({x["kind"] for x in i["ids"]}, {"Google Analytics", "Meta Pixel"}); self.assertEqual((i["forms"], i["contacts"]), (["https://collect.icu/p"], ["https://wa.me/6591234567"]))

    def test_hunting_noise(self):
        for bad in ("singpass-verify.top", "dbs-login.top", "ocbc-secure.com", "dbs-secure.vercel.app"): self.assertTrue(osint._imitates(bad), bad)
        for host, title, want in (("ninjavan-sh.top", "Suspected Phishing | Cloudflare", "high"), ("carousellpay.sureauth-gate.us.cc", "", "high"), ("singtel.netlify.app", "Login | Singtel", "high"), ("www.ocbc.com.hk", "OCBC - Personal Banking", "low"), ("carousell.de", "steht zum Verkauf", "low"), ("singpost.uk", "Ian's Singpost", "low"), ("carousell.tv", "Carousell", "low")):
            self.assertEqual(osint.grade(host, title), want, host)
        for ok in ("simplygoodboutique.com", "trustbank.dz", "clients.dbs.lv", "consulta-cpf.com.br", "dbs.thecommencementgroup.com", "www.dbs.com.sg", "singpass.gov.sg"): self.assertFalse(osint._imitates(ok), ok)


class App(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp()); cls.start()
        cls.jar = {}
        r = cls.call("setup", {"username": "alex", "display": "Alex", "password": "correct horse 9", "confirm": "correct horse 9"}, "admin")
        cls.code = r[1]["recovery"]

    @classmethod
    def start(cls):
        (cls.dir / "port.txt").unlink(missing_ok=True)
        cls.p = subprocess.Popen([sys.executable, str(ROOT / "app/main.py")], env={**os.environ, "SCAMSNIFFER_DATA": str(cls.dir), "SCAMSNIFFER_NO_BROWSER": "1", "SCAMSNIFFER_PORT": "8790"})
        for _ in range(100):
            time.sleep(.1)
            try: cls.port = int((cls.dir / "port.txt").read_text()); break
            except (OSError, ValueError): pass
        time.sleep(.4)

    @classmethod
    def tearDownClass(cls):
        cls.p.kill(); cls.p.wait(); shutil.rmtree(cls.dir, ignore_errors=True)

    @classmethod
    def call(cls, path, body=None, who="admin", raw=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=60)
        hd = {"X-Scam-Sniffer": "1", "Content-Type": "application/octet-stream" if raw is not None else "application/json"}
        if cls.__dict__.get("jar", {}).get(who): hd["Cookie"] = cls.jar[who]
        c.request("POST", "/api/" + path, raw if raw is not None else json.dumps(body or {}), {**hd, **(headers or {})})
        r = c.getresponse(); d = json.loads(r.read()); c.close()
        if r.getheader("Set-Cookie"): cls.jar[who] = r.getheader("Set-Cookie").split(";")[0]
        return r.status, d

    def add(self, name, role):
        s, d = self.call("users/create", {"username": name, "display": name, "role": role}); self.assertEqual(s, 200, d)
        self.assertEqual(self.call("login", {"username": name, "password": d["password"]}, name)[0], 200)
        self.assertEqual(self.call("cases", {}, name)[0], 403)  # must change password first
        self.assertEqual(self.call("password", {"current": d["password"], "new": f"brand new pass 77"}, name)[0], 200)

    def test_1_roles_and_cases(self):
        for n, r in (("vol.one", "volunteer"), ("vol.two", "volunteer"), ("lead1", "lead"), ("view1", "viewer")): self.add(n, r)
        msg = "Transfer to safe account for investigation. Call +65 9123 4567, visit http://dbs-verify.top/login secretvictimtext"
        s, c = self.call("case/create", {"text": msg, "summary": "Seen in a chat group", "channel": "SMS", "register": True, "assessment": {}}, "vol.one"); self.assertEqual(s, 200, c)
        self.assertEqual(self.call("case/get", {"id": c["id"]}, "vol.two")[0], 404)
        self.assertEqual(self.call("case/update", {"id": c["id"], "status": "ready"}, "vol.two")[0], 404)
        self.assertEqual(self.call("cases", {}, "view1")[0], 403)
        self.assertEqual(self.call("case/get", {"id": c["id"]}, "lead1")[1]["case"]["summary"], "Seen in a chat group")
        for p in ("users", "audit", "settings", "backup", "case/delete", "users/create"): self.assertEqual(self.call(p, {}, "lead1")[0], 403, p)
        for p in ("cases/export", "bundle/export", "registry/delete", "registry/import"): self.assertEqual(self.call(p, {}, "vol.one")[0], 403, p)
        self.assertEqual(self.call("case/update", {"id": c["id"], "owner": "x"}, "vol.one")[0], 403)
        r = self.call("analyse", {"text": "call 91234567"}, "vol.two")[1]["result"]
        self.assertEqual(r["matches"][0]["status"], "suspected"); self.assertEqual(r["related"], [])
        self.assertEqual(self.call("registry/save", {"kind": "phone", "value": "91234567", "status": "confirmed"}, "vol.one")[0], 403)
        self.assertEqual(self.call("registry/save", {"kind": "phone", "value": "91234567", "status": "confirmed"}, "lead1")[0], 200)
        self.assertGreaterEqual(self.call("analyse", {"text": "call 91234567"}, "vol.two")[1]["result"]["score"], 85)
        self.assertEqual(self.call("registry/save", {"kind": "domain", "value": "dbs.com.sg"}, "lead1")[0], 400)
        png = b"\x89PNG\r\n\x1a\n" + b"evidencebytes" * 9
        s, e = self.call("evidence/add?" + urllib.parse.urlencode({"id": c["id"], "name": "../shot<1>.png", "dhash": "00ff00ff00ff00ff"}), raw=png, who="vol.one"); self.assertEqual(s, 200, e)
        self.assertEqual(self.call("evidence/get", {"id": c["id"], "file": e["file"]}, "vol.two")[0], 404)
        g = self.call("evidence/get", {"id": c["id"], "file": e["file"]}, "vol.one")[1]; self.assertTrue(g["intact"]); self.assertEqual(base64.b64decode(g["b64"]), png)
        s, x = self.call("case/create", {"text": "hello", "title": "<script>alert(1)</script>"}, "vol.one")
        self.assertNotIn(c["id"], [i["id"] for i in self.call("forensic", {"tool": "verify", "value": __import__("hashlib").sha256(png).hexdigest()}, "vol.two")[1]["rows"]])
        # reports
        b = self.call("report/build", {"ids": [c["id"]]}, "vol.one")[1]
        self.assertIn("dbs-verify[.]top", b["group"]); self.assertNotIn("http://dbs-verify.top", b["group"])
        self.assertIn("http://dbs-verify.top/login", next(f["value"] for f in b["form"] if f["label"] == "Details")); self.assertTrue(b["guardian"]); self.assertIn("form.gov.sg", b["form_url"])
        ans = b["items"][0]["answers"]; self.assertEqual(ans["nature"], "Scam content"); self.assertIn("http://dbs-verify.top/login", next(w["values"] for w in ans["where"] if w["label"] == "Website"))
        self.assertEqual(self.call("case/update", {"id": c["id"], "nature": "nonsense"}, "vol.one")[0], 400)
        self.call("case/update", {"id": c["id"], "nature": "Illegal Gambling Content"}, "vol.one"); self.assertIn("malicious", self.call("report/build", {"ids": [c["id"]]}, "vol.one")[1]["items"][0]["answers"]["why_label"]); self.call("case/update", {"id": c["id"], "nature": "Scam content"}, "vol.one")
        self.assertEqual(self.call("report/build", {"ids": [c["id"]]}, "vol.two")[0], 404)
        self.assertEqual(self.call("report/sent", {"ids": [c["id"]], "to": "spf", "ref": "IW-1"}, "vol.one")[0], 200)
        got = self.call("case/get", {"id": c["id"]}, "vol.one")[1]["case"]; self.assertEqual((got["status"], got["reports"][0]["ref"]), ("reported", "IW-1"))
        z = zipfile.ZipFile(io.BytesIO(base64.b64decode(self.call("report/pack", {"ids": [c["id"], x["id"]]}, "vol.one")[1]["b64"])))
        self.assertEqual(z.read(f"{c['ref']}/evidence/{got['evidence'][0]['name']}"), png); self.assertTrue(all(".." not in n.split("/") for n in z.namelist()))
        self.assertNotIn("<script>", z.read(f"{x['ref']}/report.html").decode())
        # patrol
        self.call("patrol", {"do": "start"}, "vol.one"); self.call("patrol", {"do": "search", "where": "TikTok", "q": "earn daily"}, "vol.one")
        y = self.call("case/create", {"link": "https://ocbc-verify.top/a", "channel": "TikTok"}, "vol.one")[1]
        p = self.call("patrol", {"do": "stop"}, "vol.one")[1]["ended"]; self.assertIn("TikTok: earn daily", p["text"]); self.assertIn(y["ref"], p["text"])
        self.assertEqual(self.call("patrol", {}, "vol.two")[1]["past"], []); self.assertEqual(self.call("patrol", {}, "view1")[0], 403)
        self.assertGreaterEqual(self.call("case/get", {"id": y["id"]}, "vol.one")[1]["case"]["assessment"]["score"], 60)
        self.assertIn("Submitted to the police form: 1", self.call("report/summary", {"days": 7}, "lead1")[1]["text"])
        self.assertEqual(self.call("settings/save", {"form_url": "javascript:alert(1)"})[0], 400); self.assertEqual(self.call("settings/save", {"form_url": "https://form.gov.sg/abc"})[0], 200)
        self.call("settings/save", {"form_url": "https://www.police.gov.sg/i-witness"}); self.assertIn("6a0bd8bd90a168375f20ec88", self.call("settings")[1]["form_url"])
        # share file round trip
        s, b = self.call("bundle/export", {"passphrase": "sharing words 1"}, "lead1"); raw = base64.b64decode(b["b64"])
        self.assertEqual(self.call("case/delete", {"id": c["id"]})[0], 200)
        self.assertEqual(self.call("bundle/import", raw=raw, who="lead1", headers={"X-Passphrase": "wrong"})[0], 403)
        self.assertEqual(self.call("bundle/import", raw=raw, who="lead1", headers={"X-Passphrase": "sharing%20words%201"})[1]["added"], 1)
        back = self.call("case/get", {"id": c["id"]}, "lead1")[1]["case"]; self.assertEqual((back["ref"], back["reports"][0]["ref"]), (c["ref"], "IW-1"))
        self.assertEqual(base64.b64decode(self.call("evidence/get", {"id": c["id"], "file": back["evidence"][0]["file"]}, "lead1")[1]["b64"]), png)

    def test_2_disk_is_encrypted(self):
        blob = b"".join(p.read_bytes() for p in self.dir.glob("scamsniffer.db*"))
        for s in (b"secretvictimtext", b"evidencebytes", b"9123", b"correct horse"): self.assertNotIn(s, blob)

    def test_3_web_protection(self):
        self.assertEqual(self.call("users", headers={"Host": "evil.com"})[0], 403)
        self.assertEqual(self.call("users", headers={"Origin": "http://evil.com"})[0], 403)
        self.assertEqual(self.call("users", headers={"X-Scam-Sniffer": "0"})[0], 403)
        self.assertEqual(self.call("users", who="nobody")[0], 401)
        for path in ("/../vault.py", "/%2e%2e/vault.py", "/data/port.txt"):
            c = http.client.HTTPConnection("127.0.0.1", self.port); c.request("GET", path); self.assertEqual(c.getresponse().status, 404); c.close()

    def test_4_lockout_reset_disable(self):
        for _ in range(5): self.assertEqual(self.call("login", {"username": "vol.two", "password": "nope"}, "tmp")[0], 401)
        self.assertEqual(self.call("login", {"username": "vol.two", "password": "brand new pass 77"}, "tmp")[0], 429)
        us = {u["username"]: u for u in self.call("users")[1]["users"]}
        pw = self.call("users/reset", {"id": us["vol.two"]["id"]})[1]["password"]
        self.assertEqual(self.call("cases", {}, "vol.two")[0], 401)  # old session ended
        self.assertEqual(self.call("login", {"username": "vol.two", "password": pw}, "tmp")[0], 200)
        self.assertEqual(self.call("users/update", {"id": us["vol.two"]["id"], "display": "x", "role": "volunteer", "active": False})[0], 200)
        self.assertEqual(self.call("login", {"username": "vol.two", "password": pw}, "tmp")[0], 403)
        self.assertEqual(self.call("users/update", {"id": us["alex"]["id"], "display": "x", "role": "viewer", "active": True})[0], 409)

    def test_5_batch_and_csv(self):
        r = self.call("batch", {"csv": 'text,other\n"Guess who? lend me $500 urgent",1\nhello there,2'})[1]["rows"]
        self.assertEqual([x["level"] for x in r][1], "none"); self.assertGreater(r[0]["score"], 35)
        r = self.call("registry/import", {"csv": "kind,value,status\nphone,+44 7700 900123,suspected\nphone,zz,suspected\nbank,=1+1,x"})[1]
        self.assertEqual((r["imported"], r["failed"]), (1, 2))

    def test_6_audit_recovery_tamper(self):
        self.assertTrue(self.call("audit")[1]["intact"])
        self.assertEqual(self.call("backup")[0], 200)
        type(self).p.kill(); self.p.wait()
        db = sqlite3.connect(self.dir / "scamsniffer.db"); db.execute("UPDATE users SET role='admin' WHERE username='view1'"); db.execute("DELETE FROM audit WHERE seq=(SELECT max(seq) FROM audit)"); db.commit(); db.close()
        self.start()
        self.assertEqual(self.call("login", {"username": "view1", "password": "brand new pass 77"}, "tmp")[0], 403)
        self.assertEqual(self.call("recover", {"code": "AAAAA-AAAAA", "username": "alex", "password": "another phrase 5", "confirm": "another phrase 5"})[0], 403)
        s, d = self.call("recover", {"code": self.code.lower(), "username": "alex", "password": "another phrase 5", "confirm": "another phrase 5"}); self.assertEqual(s, 200, d)
        self.assertNotEqual(d["recovery"], self.code)
        self.assertFalse(self.call("audit")[1]["intact"])
        self.assertGreaterEqual(len(self.call("cases")[1]["cases"]), 2)


if __name__ == "__main__":
    unittest.main(verbosity=1)
