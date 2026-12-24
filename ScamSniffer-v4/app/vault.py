"""Encryption, accounts, encrypted record store and tamper-evident audit log.

Everything sensitive is AES-256-GCM encrypted with one random data key. The data
key is never written to disk in the clear: it is wrapped separately for each user
with a key derived from that user's password (scrypt), and once for the recovery
code. A correct password is simply one that unwraps the key.
"""
import base64, ctypes, datetime as dt, hashlib, hmac, json, os, re, secrets, sqlite3, threading, time
from pathlib import Path

# ── AES-256-GCM through the Windows CNG library (bcrypt.dll), so no pip packages ──
_b = ctypes.WinDLL("bcrypt")
_vp = ctypes.c_void_p
_ul = ctypes.c_ulong
_b.BCryptOpenAlgorithmProvider.argtypes = [ctypes.POINTER(_vp), ctypes.c_wchar_p, ctypes.c_wchar_p, _ul]
_b.BCryptSetProperty.argtypes = [_vp, ctypes.c_wchar_p, _vp, _ul, _ul]
_b.BCryptGenerateSymmetricKey.argtypes = [_vp, ctypes.POINTER(_vp), _vp, _ul, ctypes.c_char_p, _ul, _ul]
_b.BCryptDestroyKey.argtypes = [_vp]
for _n in ("BCryptEncrypt", "BCryptDecrypt"):
    getattr(_b, _n).argtypes = [_vp, ctypes.c_char_p, _ul, _vp, _vp, _ul, _vp, _ul, ctypes.POINTER(_ul), _ul]
for _n in ("BCryptOpenAlgorithmProvider", "BCryptSetProperty", "BCryptGenerateSymmetricKey",
           "BCryptDestroyKey", "BCryptEncrypt", "BCryptDecrypt"):
    getattr(_b, _n).restype = _ul


class _AuthInfo(ctypes.Structure):
    _fields_ = [("cbSize", _ul), ("dwInfoVersion", _ul), ("pbNonce", _vp), ("cbNonce", _ul),
                ("pbAuthData", _vp), ("cbAuthData", _ul), ("pbTag", _vp), ("cbTag", _ul),
                ("pbMacContext", _vp), ("cbMacContext", _ul), ("cbAAD", _ul),
                ("cbData", ctypes.c_ulonglong), ("dwFlags", _ul)]


_alg = _vp()
if _b.BCryptOpenAlgorithmProvider(ctypes.byref(_alg), "AES", None, 0):
    raise RuntimeError("Windows AES provider unavailable")
_mode = ctypes.create_unicode_buffer("ChainingModeGCM")
if _b.BCryptSetProperty(_alg, "ChainingMode", _mode, ctypes.sizeof(_mode), 0):
    raise RuntimeError("Windows AES-GCM unavailable")


class CryptoError(Exception):
    pass


def _gcm(fn, key, nonce, data, aad, tag):
    h = _vp()
    if _b.BCryptGenerateSymmetricKey(_alg, ctypes.byref(h), None, 0, key, len(key), 0):
        raise CryptoError("key")
    try:
        nb = ctypes.create_string_buffer(nonce, len(nonce))
        ab = ctypes.create_string_buffer(aad, len(aad) or 1)
        tb = ctypes.create_string_buffer(tag, 16)
        info = _AuthInfo(ctypes.sizeof(_AuthInfo), 1, ctypes.cast(nb, _vp), len(nonce),
                         ctypes.cast(ab, _vp) if aad else None, len(aad), ctypes.cast(tb, _vp), 16)
        out = ctypes.create_string_buffer(max(1, len(data)))
        n = _ul()
        if fn(h, data, len(data), ctypes.byref(info), None, 0, out, len(data), ctypes.byref(n), 0):
            raise CryptoError("Data could not be decrypted (wrong key or modified data).")
        return out.raw[:n.value], tb.raw[:16]
    finally:
        _b.BCryptDestroyKey(h)


def seal(key, data, aad=b""):
    nonce = secrets.token_bytes(12)
    ct, tag = _gcm(_b.BCryptEncrypt, key, nonce, data, aad, b"\0" * 16)
    return nonce + tag + ct


def unseal(key, blob, aad=b""):
    if len(blob) < 28:
        raise CryptoError("truncated")
    return _gcm(_b.BCryptDecrypt, key, blob[:12], blob[28:], aad, blob[12:28])[0]


def kdf(password, salt):
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2 ** 15, r=8, p=1, maxmem=2 ** 26, dklen=32)


def now():
    return dt.datetime.now().isoformat(timespec="seconds")


class UserError(Exception):
    """An error whose message is safe and useful to show to the user."""
    def __init__(self, msg, status=400):
        super().__init__(msg)
        self.status = status


ROLES = ("admin", "lead", "volunteer", "viewer")
USER_RE = re.compile(r"[a-z0-9][a-z0-9._-]{2,31}")
COMMON = {"password", "password1", "password123", "1234567890", "0123456789", "qwertyuiop", "singapore",
          "singapore1", "scamsniffer", "cyberguardian", "iloveyou12", "administrator", "changeme123"}


def check_password(pw, username=""):
    if not isinstance(pw, str) or len(pw) < 10:
        raise UserError("Use a password of at least 10 characters. A short sentence works well.")
    if len(pw) > 200:
        raise UserError("That password is too long (200 characters maximum).")
    low = pw.lower()
    if low in COMMON or len(set(low)) < 5 or (username and username.lower() in low):
        raise UserError("That password is too easy to guess. Avoid common words and your username.")


class Rows(list):
    def fetchone(self):
        return self[0] if self else None

    fetchall = lambda self: self


class SafeDB:
    """One connection shared by all request threads. Every statement runs and is read completely under the vault's lock."""
    def __init__(self, path, lock):
        self.raw, self.lock = sqlite3.connect(path, check_same_thread=False, isolation_level=None), lock
        self.raw.row_factory = sqlite3.Row

    def execute(self, sql, args=()):
        with self.lock:
            return Rows(self.raw.execute(sql, args).fetchall())

    def executescript(self, sql):
        with self.lock:
            self.raw.executescript(sql)

    def backup(self, target):
        with self.lock:
            self.raw.backup(target)

    def close(self):
        with self.lock:
            self.raw.close()


class Vault:
    MAX_FAILS = 5
    LOCK_SECONDS = 300

    def __init__(self, folder):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.path = self.folder / "scamsniffer.db"
        self.lock = threading.RLock()
        self.key = None
        self.cache = {}
        self.db = SafeDB(self.path, self.lock)
        self.db.executescript("""
            PRAGMA journal_mode=WAL;
            PRAGMA secure_delete=ON;
            CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v BLOB);
            CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, username TEXT UNIQUE, display TEXT, role TEXT,
                active INTEGER, must_change INTEGER, salt BLOB, wrapped BLOB, mac BLOB, fails INTEGER DEFAULT 0,
                locked_until REAL DEFAULT 0, created TEXT, last_login TEXT);
            CREATE TABLE IF NOT EXISTS docs(kind TEXT, id TEXT, blob BLOB, PRIMARY KEY(kind,id));
            CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY, blob BLOB);
            CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB, mac BLOB);
        """)

    def close(self):
        with self.lock:
            self.lock_vault()
            self.db.close()  # also folds the write-ahead log back into the main file

    # ── keys ──
    def _sub(self, label):
        return hmac.new(self.key, label.encode(), hashlib.sha256).digest()

    def _meta(self, k):
        r = self.db.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return r[0] if r else None

    def _set_meta(self, k, v):
        self.db.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (k, v))

    @property
    def is_setup(self):
        return self.db.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None

    def lock_vault(self):
        with self.lock:
            self.key = None
            self.cache.clear()

    def _new_recovery(self):
        alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
        code = "-".join("".join(secrets.choice(alphabet) for _ in range(5)) for _ in range(5))
        salt = secrets.token_bytes(16)
        self._set_meta("rec_salt", salt)
        self._set_meta("rec_wrap", seal(kdf(code, salt), self.key, b"recovery"))
        return code

    def setup(self, username, display, password):
        with self.lock:
            if self.is_setup:
                raise UserError("This copy is already set up.", 409)
            username = self._clean_name(username)
            check_password(password, username)
            self.key = secrets.token_bytes(32)
            self.db.execute("BEGIN IMMEDIATE")
            try:
                code = self._new_recovery()
                self._insert_user(username, display, "admin", password, False)
                self.db.execute("UPDATE users SET last_login=?", (now(),))
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                self.key = None
                raise
            self.log(username, "setup", "First administrator created")
            return code

    # ── users ──
    @staticmethod
    def _clean_name(username):
        username = str(username or "").strip().lower()
        if not USER_RE.fullmatch(username):
            raise UserError("Usernames are 3–32 characters: letters, digits, dot, dash or underscore.")
        return username

    def _user_mac(self, uid, username, role, active):
        return hmac.new(self._sub("user-row"), json.dumps([uid, username, role, int(active)]).encode(), hashlib.sha256).digest()

    def _insert_user(self, username, display, role, password, must_change):
        uid = secrets.token_hex(8)
        salt = secrets.token_bytes(16)
        self.db.execute("INSERT INTO users(id,username,display,role,active,must_change,salt,wrapped,mac,created) VALUES(?,?,?,?,1,?,?,?,?,?)",
                        (uid, username, str(display or username).strip()[:80], role, int(must_change), salt,
                         seal(kdf(password, salt), self.key, uid.encode()), self._user_mac(uid, username, role, 1), now()))
        return uid

    def user(self, uid):
        r = self.db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if not r:
            raise UserError("Account not found.", 404)
        return r

    @staticmethod
    def public(r):
        return {k: r[k] for k in ("id", "username", "display", "role", "created", "last_login")} | {
            "active": bool(r["active"]), "must_change": bool(r["must_change"]), "locked": r["locked_until"] > time.time()}

    def users(self):
        with self.lock:
            return [self.public(r) for r in self.db.execute("SELECT * FROM users ORDER BY username")]

    def login(self, username, password):
        username = str(username or "").strip().lower()
        password = str(password or "")[:200]
        bad = UserError("Wrong username or password.", 401)
        with self.lock:
            r = self.db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            if not r:
                kdf(password, b"0" * 16)  # same work as a real attempt
                raise bad
            if r["locked_until"] > time.time():
                mins = int((r["locked_until"] - time.time()) // 60) + 1
                raise UserError(f"Too many wrong passwords. Try again in {mins} minute(s), or ask an administrator to reset it.", 429)
            try:
                key = unseal(kdf(password, r["salt"]), r["wrapped"], r["id"].encode())
            except CryptoError:
                fails = r["fails"] + 1
                until = time.time() + self.LOCK_SECONDS if fails >= self.MAX_FAILS else 0
                self.db.execute("UPDATE users SET fails=?, locked_until=? WHERE id=?", (0 if until else fails, until, r["id"]))
                if self.key:
                    self.log(username, "login.failed", "Account locked for 5 minutes" if until else "Wrong password")
                raise bad
            fresh = self.key is None
            self.key = key
            if not hmac.compare_digest(r["mac"], self._user_mac(r["id"], r["username"], r["role"], r["active"])):
                if fresh:
                    self.lock_vault()
                raise UserError("This account's record was changed outside the app. Ask an administrator to recover it.", 403)
            if not r["active"]:
                if fresh:
                    self.lock_vault()
                raise UserError("This account is disabled. Ask an administrator.", 403)
            self.db.execute("UPDATE users SET fails=0, locked_until=0, last_login=? WHERE id=?", (now(), r["id"]))
            self.log(username, "login", f"Signed in ({r['fails']} failed attempts before)" if r["fails"] else "Signed in")
            return self.user(r["id"])

    def verify(self, uid, password):
        r = self.user(uid)
        try:
            unseal(kdf(str(password or "")[:200], r["salt"]), r["wrapped"], r["id"].encode())
        except CryptoError:
            raise UserError("Your current password is not correct.", 403)

    def set_password(self, uid, password, must_change):
        r = self.user(uid)
        check_password(password, r["username"])
        salt = secrets.token_bytes(16)
        self.db.execute("UPDATE users SET salt=?, wrapped=?, must_change=?, fails=0, locked_until=0 WHERE id=?",
                        (salt, seal(kdf(password, salt), self.key, uid.encode()), int(must_change), uid))

    def create_user(self, username, display, role, password):
        with self.lock:
            username = self._clean_name(username)
            if role not in ROLES:
                raise UserError("Unknown role.")
            check_password(password, username)
            if self.db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
                raise UserError("That username is already taken.", 409)
            return self._insert_user(username, display, role, password, True)

    def _admins(self, excluding=""):
        return self.db.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1 AND id<>?", (excluding,)).fetchone()[0]

    def update_user(self, uid, display, role, active):
        with self.lock:
            r = self.user(uid)
            if role not in ROLES:
                raise UserError("Unknown role.")
            if r["role"] == "admin" and (role != "admin" or not active) and not self._admins(uid):
                raise UserError("This is the only active administrator. Create or promote another one first.", 409)
            self.db.execute("UPDATE users SET display=?, role=?, active=?, mac=? WHERE id=?",
                            (str(display or r["username"]).strip()[:80], role, int(bool(active)),
                             self._user_mac(uid, r["username"], role, bool(active)), uid))

    def delete_user(self, uid):
        with self.lock:
            r = self.user(uid)
            if r["role"] == "admin" and not self._admins(uid):
                raise UserError("This is the only active administrator, so it cannot be deleted.", 409)
            self.db.execute("DELETE FROM users WHERE id=?", (uid,))

    def recover(self, code, username, password):
        """Reset (or restore) an administrator with the recovery code; issues a new code."""
        with self.lock:
            username = self._clean_name(username)
            check_password(password, username)
            wrap, salt = self._meta("rec_wrap"), self._meta("rec_salt")
            code = re.sub(r"[^A-Z0-9]", "", str(code or "").upper())
            code = "-".join(code[i:i + 5] for i in range(0, len(code), 5))
            try:
                key = unseal(kdf(code[:64], salt or b"0" * 16), wrap or b"", b"recovery")
            except CryptoError:
                raise UserError("That recovery code is not correct.", 403)
            self.key = key
            r = self.db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            if r and r["role"] != "admin":
                raise UserError("The recovery code can only reset an administrator account, or create a new one.", 403)
            if r:
                self.db.execute("UPDATE users SET active=1, mac=? WHERE id=?", (self._user_mac(r["id"], username, "admin", 1), r["id"]))
                self.set_password(r["id"], password, False)
            else:
                self._insert_user(username, username, "admin", password, False)
            self.log(username, "recovery", "Administrator access recovered with the recovery code")
            return self._new_recovery()

    # ── encrypted records ──
    def _need(self):
        if not self.key:
            raise UserError("Please sign in.", 401)

    def all(self, kind):
        """A snapshot, so that callers can loop over it while another thread saves."""
        with self.lock:
            return dict(self._live(kind))

    def _live(self, kind):
        with self.lock:
            self._need()
            if kind not in self.cache:
                k = self._sub("docs")
                self.cache[kind] = {r["id"]: json.loads(unseal(k, r["blob"], f"{kind}/{r['id']}".encode()))
                                    for r in self.db.execute("SELECT id,blob FROM docs WHERE kind=?", (kind,))}
            return self.cache[kind]

    def get(self, kind, id_):
        with self.lock:
            return self._live(kind).get(id_)

    def put(self, kind, id_, doc):
        with self.lock:
            cache = self._live(kind)
            blob = seal(self._sub("docs"), json.dumps(doc, ensure_ascii=False).encode(), f"{kind}/{id_}".encode())
            self.db.execute("INSERT OR REPLACE INTO docs VALUES(?,?,?)", (kind, id_, blob))
            cache[id_] = json.loads(json.dumps(doc))

    def delete(self, kind, id_):
        with self.lock:
            self._live(kind).pop(id_, None)
            self.db.execute("DELETE FROM docs WHERE kind=? AND id=?", (kind, id_))

    # ── evidence files (encrypted, never cached in memory) ──
    def put_file(self, id_, data):
        with self.lock:
            self._need()
            self.db.execute("INSERT OR REPLACE INTO files VALUES(?,?)", (id_, seal(self._sub("files"), data, id_.encode())))

    def get_file(self, id_):
        with self.lock:
            self._need()
            r = self.db.execute("SELECT blob FROM files WHERE id=?", (id_,)).fetchone()
            return unseal(self._sub("files"), r[0], id_.encode()) if r else None

    def drop_file(self, id_):
        with self.lock:
            self.db.execute("DELETE FROM files WHERE id=?", (id_,))

    def bulk(self):
        """Context manager that groups many writes into one fast transaction."""
        v = self

        class _Tx:
            def __enter__(self):
                v.lock.acquire()
                v.db.execute("BEGIN IMMEDIATE")

            def __exit__(self, et, *_):
                try:
                    v.db.execute("ROLLBACK" if et else "COMMIT")
                    if et:
                        v.cache.clear()
                finally:
                    v.lock.release()
        return _Tx()

    # ── audit log: each entry's MAC covers the previous one, so edits and gaps show ──
    def log(self, who, action, detail=""):
        with self.lock:
            if not self.key:
                return
            prev = self.db.execute("SELECT mac FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            blob = seal(self._sub("audit"), json.dumps([now(), who, action, str(detail)[:500]], ensure_ascii=False).encode())
            mac = hmac.new(self._sub("chain"), (prev[0] if prev else b"") + blob, hashlib.sha256).digest()
            self.db.execute("INSERT INTO audit(blob,mac) VALUES(?,?)", (blob, mac))
            count, head, broken = self._audit_head()
            # If the stored head no longer matches the last row, someone removed entries: remember that for good.
            broken = broken or head != (base64.b64encode(prev[0]).decode() if prev else "")
            self._set_meta("audit_head", seal(self._sub("audit"), json.dumps([count + 1, base64.b64encode(mac).decode(), broken]).encode()))

    def _audit_head(self):
        raw = self._meta("audit_head")
        if raw is None:
            return 0, "", self.db.execute("SELECT COUNT(*) FROM audit").fetchone()[0] > 1
        try:
            return json.loads(unseal(self._sub("audit"), raw))
        except CryptoError:
            return 0, "", True

    def audit(self, limit=500):
        with self.lock:
            self._need()
            prev, ok, rows = b"", True, []
            k, c = self._sub("audit"), self._sub("chain")
            for r in self.db.execute("SELECT seq,blob,mac FROM audit ORDER BY seq"):
                ok &= hmac.compare_digest(r["mac"], hmac.new(c, prev + r["blob"], hashlib.sha256).digest())
                prev = r["mac"]
                try:
                    rows.append([r["seq"], *json.loads(unseal(k, r["blob"]))])
                except CryptoError:
                    ok = False
            n, head, broken = self._audit_head()
            ok &= not broken and n == len(rows) and head == base64.b64encode(prev).decode()
            return {"intact": bool(ok), "total": len(rows), "rows": rows[::-1][:limit]}

    # ── backup: the copy stays encrypted, so it opens with the same passwords ──
    def backup(self, tag="manual"):
        folder = self.folder / "backups"
        folder.mkdir(exist_ok=True)
        target = folder / f"{tag}-{dt.datetime.now():%Y%m%d-%H%M%S}.db"
        with self.lock:
            out = sqlite3.connect(target)
            try:
                self.db.backup(out)
            finally:
                out.close()
        if tag == "auto":
            for old in sorted(folder.glob("auto-*.db"))[:-7]:
                old.unlink(missing_ok=True)
        return target

    def auto_backup(self):
        folder = self.folder / "backups"
        if not list(folder.glob(f"auto-{dt.datetime.now():%Y%m%d}-*.db")):
            self.backup("auto")


def seal_bundle(obj, passphrase):
    if len(passphrase or "") < 10:
        raise UserError("Use a sharing passphrase of at least 10 characters.")
    salt = secrets.token_bytes(16)
    return b"SSBUNDLE1" + salt + seal(kdf(passphrase, salt), json.dumps(obj, ensure_ascii=False).encode(), b"bundle")


def open_bundle(raw, passphrase):
    if not raw.startswith(b"SSBUNDLE1"):
        raise UserError("That is not a Scam Sniffer case bundle.")
    try:
        return json.loads(unseal(kdf(str(passphrase or ""), raw[9:25]), raw[25:], b"bundle"))
    except CryptoError:
        raise UserError("Wrong passphrase, or the file is damaged.", 403)
