"use strict";
// All untrusted text is placed with textContent (never innerHTML), so a scam message cannot run code here.

const $ = (s, r = document) => r.querySelector(s);
function h(tag, props, ...kids) {
  const svg = ["svg", "rect", "text", "line", "path", "g"].includes(tag);
  const e = svg ? document.createElementNS("http://www.w3.org/2000/svg", tag) : document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "class") e.setAttribute("class", v);
    else if (k === "value") e.value = v;
    else if (k === "checked" || k === "disabled" || k === "selected") e[k] = !!v;
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat(9)) if (c !== null && c !== undefined && c !== false) e.append(c.nodeType ? c : String(c));
  return e;
}
const fill = (el, ...kids) => { el.replaceChildren(...kids.flat(9).filter(k => k !== null && k !== undefined && k !== false)); return el; };
const RANK = { viewer: 0, volunteer: 1, lead: 2, admin: 3 };
const ROLE = { viewer: "Viewer", volunteer: "Volunteer", lead: "Team lead", admin: "Administrator" };
const KIND = { phone: "Phone", domain: "Website", email: "E-mail", bank: "Bank account", wallet: "Crypto wallet", telegram: "Telegram", uen: "UEN", ip: "IP address" };
const REG = { suspected: "Suspected", confirmed: "Confirmed scam", cleared: "Cleared" };
const STATUS = { new: "New", reviewing: "Reviewing", advised: "Advised", reported: "Reported", closed: "Closed" };
let me = null, org = "", C = null, page = "check", timer = null, last = null, lastUser = null;
const can = r => RANK[me.role] >= RANK[r];
const when = s => (s || "").replace("T", " ").slice(0, 16);
const money = n => "S$" + Number(n || 0).toLocaleString("en-SG", { maximumFractionDigits: 0 });

function toast(m, bad) {
  const d = h("div", { class: bad ? "bad" : "" }, m);
  $("#toast").append(d); setTimeout(() => d.remove(), bad ? 7000 : 3500);
}
async function api(path, body, opt = {}) {
  let r;
  try {
    r = await fetch("/api/" + path, { method: "POST", headers: { "X-Scam-Sniffer": "1", "Content-Type": opt.raw ? "application/octet-stream" : "application/json", ...(opt.headers || {}) }, body: opt.raw || JSON.stringify(body || {}) });
  } catch { throw new Error("Scam Sniffer is not running. Close this window and start it again."); }
  const d = await r.json().catch(() => ({ error: "Unexpected reply" }));
  if (r.status === 401 && me) { me = null; clearInterval(timer); gate("login", "You were signed out. Please sign in again."); }
  if (!r.ok) throw new Error(d.error || "Request failed");
  return d;
}
/** Run an async action from a button: disables it, shows errors. */
const act = fn => async ev => {
  ev?.preventDefault?.();
  const b = ev?.submitter || (ev?.currentTarget?.tagName === "BUTTON" ? ev.currentTarget : null);
  if (b) b.disabled = true;
  try { await fn(ev); } catch (e) { if (e.message) toast(e.message, true); } finally { if (b) b.disabled = false; }
};
const btn = (label, fn, cls = "") => h("button", { type: "button", class: cls, onclick: act(fn) }, label);
const field = (label, input, hint) => h("label", { class: "field" }, label, hint && h("span", { class: "hint" }, hint), input);
const select = (name, pairs, value) => h("select", { name }, pairs.map(([v, t]) => h("option", { value: v, selected: v === value }, t)));
const data = f => Object.fromEntries(new FormData(f));
const table = (head, rows, empty = "Nothing here yet.") => rows.length ? h("div", { class: "tw" }, h("table", {}, head.some(Boolean) && h("thead", {}, h("tr", {}, head.map(x => h("th", { scope: "col", class: x.startsWith("#") ? "num" : "" }, x.replace("#", ""))))), h("tbody", {}, rows))) : h("div", { class: "empty" }, h("p", {}, empty));
const levelTag = (l, t) => h("span", { class: "tag " + (l || "none") }, t || { high: "High risk", medium: "Suspicious", low: "Some signs", none: "No signs" }[l || "none"]);
const tag = (t, c = "plain") => h("span", { class: "tag " + c }, t);
async function copy(t) { try { await navigator.clipboard.writeText(t); toast("Copied"); } catch { toast("Copy failed. Select the text and press Ctrl+C.", true); } }
function save(name, content, type = "text/csv;charset=utf-8") {
  const u = URL.createObjectURL(new Blob([content], { type }));
  h("a", { href: u, download: name }).click(); setTimeout(() => URL.revokeObjectURL(u), 5000); toast("Saved to your Downloads folder: " + name);
}
const pick = accept => new Promise((res, rej) => { const i = h("input", { type: "file", accept }); i.onchange = () => res(i.files[0]); i.oncancel = () => rej(new Error("")); i.click(); });
function dialog(title, ...kids) {
  const d = h("dialog", { "aria-label": title }, h("div", { class: "stack" }, h("div", { class: "row between" }, h("h2", {}, title), h("button", { type: "button", class: "small", onclick: () => d.close() }, "Close")), kids));
  d.addEventListener("close", () => d.remove()); document.body.append(d); d.showModal(); return d;
}
const confirmDo = (title, text, label, fn) => { const d = dialog(title, h("p", {}, text), h("div", { class: "row end" }, h("button", { type: "button", onclick: () => d.close() }, "Cancel"), btn(label, async () => { await fn(); d.close(); }, "danger"))); };
function tabs(items, first) {
  const body = h("div"), bar = h("div", { class: "tabs", role: "tablist" });
  const open = k => { [...bar.children].forEach(b => b.setAttribute("aria-selected", b.dataset.k === k)); fill(body, items.find(i => i[0] === k)[2]()); };
  items.forEach(([k, t]) => bar.append(h("button", { type: "button", role: "tab", "data-k": k, onclick: () => open(k) }, t)));
  open(first || items[0][0]); return h("div", {}, bar, body);
}
function tipOn(el, text) {
  const t = $("#tip"), show = () => { t.textContent = text; t.hidden = false; const r = el.getBoundingClientRect(); t.style.left = Math.max(4, r.left + r.width / 2 - t.offsetWidth / 2) + "px"; t.style.top = Math.max(4, r.top - 34) + "px"; };
  el.addEventListener("mouseenter", show); el.addEventListener("focus", show); ["mouseleave", "blur"].forEach(e => el.addEventListener(e, () => t.hidden = true)); return el;
}

/* ── Sign-in, first set-up, recovery ─────────────────────────────────────── */
function gate(mode, note) {
  const T = { setup: ["Set up Scam Sniffer", "Create the first administrator. This person adds the other volunteers."], login: ["Sign in", ""], recover: ["Recover administrator access", "Use the recovery code that was shown at set-up."], change: ["Choose your own password", "Your administrator gave you a temporary one."] }[mode];
  const pw = (n, l, ac, hint) => field(l, h("input", { name: n, type: "password", required: true, autocomplete: ac }), hint);
  const hint = "At least 10 characters. A short sentence works well.";
  const form = h("form", { class: "stack", onsubmit: act(async ev => {
    const b = data(ev.target);
    if (mode === "change") { if (b.new !== b.confirm) throw new Error("The two passwords do not match."); await api("password", b); toast("Password changed"); return boot(); }
    const r = await api(mode, b);
    if (r.recovery) return showCode(r.recovery);
    await boot();
  }) },
    mode === "setup" && field("Your name", h("input", { name: "display", required: true, maxlength: 80 })),
    mode === "recover" && field("Recovery code", h("input", { name: "code", required: true, class: "mono" })),
    mode !== "change" && field(mode === "recover" ? "Administrator username" : "Username", h("input", { name: "username", required: true, autocomplete: "username", autocapitalize: "none", spellcheck: "false" }), mode === "setup" ? "Small letters and digits, for example alex" : ""),
    mode === "login" && pw("password", "Password", "current-password"),
    mode === "change" && [pw("current", "Temporary password", "current-password"), pw("new", "New password", "new-password", hint), pw("confirm", "Type it again", "new-password")],
    ["setup", "recover"].includes(mode) && [pw("password", mode === "setup" ? "Password" : "New password", "new-password", hint), pw("confirm", "Type it again", "new-password")],
    h("button", { class: "primary" }, { setup: "Create administrator", login: "Sign in", recover: "Reset access", change: "Save password" }[mode]),
    mode === "login" && h("button", { type: "button", class: "link small", onclick: () => gate("recover") }, "Administrator forgot the password?"),
    mode === "recover" && h("button", { type: "button", class: "link small", onclick: () => gate("login") }, "Back to sign in"));
  document.querySelectorAll("dialog").forEach(d => d.close());
  fill($("#app"), h("div", { class: "gate" }, h("div", { class: "panel stack" }, h("div", {}, h("div", { class: "muted" }, "Scam Sniffer 4"), h("h1", {}, T[0]), T[1] && h("p", { class: "muted" }, T[1])), note && h("div", { class: "notice" }, note), form,
    mode === "setup" && h("p", { class: "muted small" }, "Everything you save is encrypted on this PC. Nothing is sent to a server."))));
  $("input", form).focus();
}
function showCode(code) {
  fill($("#app"), h("div", { class: "gate" }, h("div", { class: "panel stack" }, h("h1", {}, "Save this recovery code"),
    h("p", {}, "It is the only way back in if every administrator forgets their password. It is shown once. Write it down and keep it away from this PC."), h("div", { class: "code" }, code),
    h("div", { class: "row" }, btn("Copy", () => copy(code)), btn("I have saved it", boot, "primary")))));
}

/* ── Shell ───────────────────────────────────────────────────────────────── */
async function boot() {
  const s = await api("status"); me = s.user;
  if (me && me.id !== lastUser) { lastUser = me.id; page = "check"; last = null; }  // never show one person's work to the next
  org = s.org; clearInterval(timer);
  if (!s.setup) return gate("setup");
  if (!me) return gate("login");
  if (me.must_change) return gate("change");
  C = await api("content");
  timer = setInterval(async () => { try { const p = await api("ping"); if (!p.signed_in && me) { me = null; clearInterval(timer); gate("login", "You were signed out because the app was idle."); } } catch { /* shown on next action */ } }, 30000);
  page = can("volunteer") ? page : page === "cases" ? "check" : page; go(page);
}
const PAGES = { check: ["Check a message", "viewer"], dash: ["Dashboard", "viewer"], cases: ["Cases", "volunteer"], registry: ["Scam registry", "viewer"], osint: ["OSINT scanner", "viewer"], tools: ["Tools", "viewer"], guide: ["Help a victim", "viewer"], users: ["Accounts", "admin"], settings: ["Settings", "admin"] };
let scanTimer = null;
function go(p, arg) {
  page = PAGES[p] || p === "me" || p === "case" ? p : "check"; clearInterval(scanTimer); $("#tip").hidden = true;
  const theme = () => { const d = document.documentElement.dataset; d.theme = d.theme === "dark" ? "light" : "dark"; localStorage.theme = d.theme; };
  const main = h("main", {});
  fill($("#app"), h("div", { class: "shell" }, h("nav", { "aria-label": "Main" }, h("div", { class: "brand" }, "Scam Sniffer"), h("div", { class: "org" }, org),
    Object.entries(PAGES).filter(([, v]) => can(v[1])).map(([k, v]) => h("button", { type: "button", "aria-current": k === page || (k === "cases" && page === "case") ? "page" : null, onclick: () => go(k) }, v[0])),
    h("div", { class: "sp" }), h("button", { type: "button", "aria-current": page === "me" ? "page" : null, onclick: () => go("me") }, me.display), h("button", { type: "button", onclick: theme }, "Light / dark"),
    h("button", { type: "button", onclick: act(async () => { await api("logout"); me = null; last = null; clearInterval(timer); gate("login"); }) }, "Sign out"),
    h("button", { type: "button", onclick: () => confirmDo("Exit Scam Sniffer?", "This closes the program. Do this before copying the folder or unplugging the USB drive.", "Exit", async () => { await api("exit"); clearInterval(timer); fill($("#app"), h("div", { class: "gate" }, h("div", { class: "panel" }, h("h1", {}, "Scam Sniffer is closed"), h("p", {}, "You can close this window.")))); }) }, "Exit program")), main));
  VIEW[page](main, arg); window.scrollTo(0, 0);
}
const head = (t, sub, ...right) => h("header", { class: "row between" }, h("div", {}, h("h1", {}, t), sub && h("p", {}, sub)), right.length ? h("div", { class: "row" }, right) : null);

/* ── Check a message ─────────────────────────────────────────────────────── */
async function toPng(blob) {
  const img = await createImageBitmap(blob).catch(() => { throw new Error("That picture could not be opened."); });
  const s = Math.min(3, Math.max(1, 1600 / img.width), 6000 / Math.max(img.width, img.height));
  const cv = h("canvas", { width: Math.round(img.width * s), height: Math.round(img.height * s) }), x = cv.getContext("2d", { willReadFrequently: true });
  x.fillStyle = "#fff"; x.fillRect(0, 0, cv.width, cv.height); x.imageSmoothingQuality = "high"; x.drawImage(img, 0, 0, cv.width, cv.height);
  let qr = null;
  for (const w of [Math.min(cv.width, 1200), 600, cv.width]) {
    const c2 = h("canvas", { width: w, height: Math.round(cv.height * w / cv.width) }), y = c2.getContext("2d"); y.drawImage(cv, 0, 0, c2.width, c2.height);
    const d = y.getImageData(0, 0, c2.width, c2.height); qr = jsQR(d.data, d.width, d.height); if (qr?.data) break;
  }
  return { png: await new Promise(r => cv.toBlob(r, "image/png")), qr: qr?.data || "" };
}
const VIEW = {};
VIEW.check = main => {
  const msg = h("textarea", { id: "msg", "aria-label": "Message to check", placeholder: "Paste a message, link, phone number, account number or full e-mail headers.\nYou can also paste or drop a screenshot, QR code, .eml, PDF, Office or APK file here." });
  const online = h("input", { type: "checkbox", checked: localStorage.online !== "0", onchange: e => localStorage.online = e.target.checked ? "1" : "0" });
  const visit = h("input", { type: "checkbox" }), out = h("div", { class: "stack", "aria-live": "polite" });
  const state = t => fill(out, h("div", { class: "panel" }, h("span", { class: "busy" }, t)));
  let run = 0;
  async function check(extra) {
    const id = ++run, text = msg.value;
    if (!text.trim()) { msg.focus(); throw new Error("Paste a message, link, number or e-mail first."); }
    state("Checking the wording, links and registry…");
    let r;
    try { r = await api("analyse", { text }); } catch (e) { fill(out); throw e; }
    if (id !== run) return;
    const links = online.checked && r.result.links.some(l => !l.official);
    last = { ...r, ...extra }; show(links);
    if (links) {
      try { const o = await api("analyse", { text, online: true, visit: visit.checked }); if (id === run) { last = { ...o, ...extra }; show(false); } }
      catch (e) { if (id === run) { show(false); toast("Online checks failed: " + e.message, true); } }
    }
  }
  const show = pending => fill(out, result(last, pending));
  async function take(f) {
    if (!f) return;
    run++;
    if (f.type.startsWith("image/")) {
      state("Reading the screenshot on this PC…");
      const { png, qr } = await toPng(f); let t = "", why = "";
      try { t = (await api("ocr", null, { raw: png })).text; } catch (e) { why = e.message; }
      msg.value = [t, qr && "QR code contains: " + qr].filter(Boolean).join("\n");
      if (!msg.value.trim()) { fill(out); throw new Error(why || "No text or QR code was found in that picture. Try a sharper or cropped screenshot."); }
      if (why) toast(why, true);
      return check({ from: qr ? "QR code: " + qr : "Text read from a screenshot. Compare it with the original, as reading errors can hide signs." });
    }
    if (f.size > 60e6) throw new Error("That file is too large (60 MB maximum).");
    state("Examining " + f.name + " without opening it…");
    try { last = await api("file?name=" + encodeURIComponent(f.name), null, { raw: f }); } catch (e) { fill(out); throw e; }
    msg.value = last.text || ""; show(false);
  }
  const box = h("div", { class: "panel stack drop" }, msg,
    h("div", { class: "row between" }, h("div", { class: "stack tight" },
      h("label", { class: "check" }, online, h("span", {}, "Look links up online ", h("span", { class: "muted small" }, "(sends only the site name to public look-up services)"))),
      h("label", { class: "check" }, visit, h("span", {}, "Also visit the links ", h("span", { class: "muted small" }, "(reads the page as text; the site will see this PC's internet address)")))),
      h("div", { class: "row" }, h("button", { type: "button", onclick: () => { run++; msg.value = ""; last = null; fill(out); msg.focus(); } }, "Clear"), btn("Choose a file", async () => take(await pick(""))), btn("Check", () => check(), "primary"))));
  box.addEventListener("dragover", e => { e.preventDefault(); box.classList.add("over"); });
  box.addEventListener("dragleave", () => box.classList.remove("over"));
  box.addEventListener("drop", e => { e.preventDefault(); box.classList.remove("over"); act(() => take(e.dataTransfer.files[0]))(); });
  msg.addEventListener("paste", e => { const f = [...e.clipboardData.files][0]; if (f) { e.preventDefault(); act(() => take(f))(); } });
  msg.addEventListener("keydown", e => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) act(() => check())(); });
  fill(main, head("Check a message", "Paste it, and every check runs automatically. Ctrl+Enter also starts it."), h("div", { class: "stack" }, box, out));
  if (last) { msg.value = last.text || ""; show(false); }
  msg.focus();
};
const strength = w => w >= .55 ? ["high", "Strong"] : w >= .3 ? ["medium", "Medium"] : ["low", "Minor"];
const signs = fs => { const seen = new Set(); return h("ul", { class: "signs" }, fs.filter(f => !seen.has(f.title + f.evidence) && seen.add(f.title + f.evidence)).map(f => h("li", {}, h("div", {}, levelTag(...strength(f.weight))), h("div", {}, h("h3", {}, f.title), h("div", {}, f.why), f.evidence && h("div", { class: "ev" }, "Found: " + f.evidence))))); };
const ADVICE = { high: "Do not click, reply, pay or share any code. Block and report the sender.", medium: "Do not act on it yet. Check with the organisation using a number you find yourself.", low: "Not enough to call it a scam. Check through an official channel before acting.", none: "This does not mean it is safe. New scams may not match any known pattern." };
function result(L, pending) {
  const r = L.result, types = r.types.map(t => t.name).join(" / ");
  const inds = Object.entries(r.indicators).flatMap(([k, vs]) => vs.map(v => [k, v]));
  return [
    h("div", { class: "verdict " + r.level }, h("div", { class: "n" }, r.score, h("small", {}, "/100")), h("div", { class: "grow" }, h("h2", {}, r.label + (types ? ": " + types : "")), h("p", {}, ADVICE[r.level]), pending && h("p", {}, h("span", { class: "busy" }, "Online checks are still running…"))),
      can("volunteer") && btn("Save as case", () => saveCase(L), "primary")),
    L.from && h("div", { class: "notice" }, L.from),
    r.skipped ? h("div", { class: "notice" }, `Only the first 5 sites were looked up online. ${r.skipped} more were checked offline.`) : null,
    h("div", { class: "cols" },
      h("div", { class: "panel stack" }, h("h2", {}, "Why"), r.findings.length ? signs(r.findings) : h("p", { class: "muted" }, "No known warning signs matched."),
        r.quoted.length ? h("p", { class: "muted small" }, "Ignored because the text warns against it: “" + r.quoted.join("”, “") + "”") : null),
      h("div", { class: "stack" }, replyBox(r),
        inds.length ? h("div", { class: "panel stack" }, h("h2", {}, "Numbers, sites and accounts found"), table(["Kind", "Value", ""], inds.map(([k, v]) => { const m = r.matches.find(x => x.kind === k && x.value === v); return h("tr", {}, h("td", { class: "nw" }, KIND[k]), h("td", { class: "wrap mono" }, v, m && h("div", {}, levelTag(m.status === "confirmed" ? "high" : "medium", "In registry: " + REG[m.status]))), h("td", { class: "num" }, can("volunteer") && !m && btn("Add to registry", () => regForm({ kind: k, value: v, type: r.types[0]?.key }), "small"))); }))) : null,
        ["NRIC/FIN", "Card number", "OTP/password", "Address"].some(k => r.personal[k]) ? h("div", { class: "notice" }, "May contain the victim's personal data: " + Object.entries(r.personal).filter(([k]) => !["Phone", "Email"].includes(k)).map(([k, n]) => `${k} (${n})`).join(", ") + ". Hide it before sharing (Tools → Hide personal data).") : null,
        r.related?.length ? h("div", { class: "panel" }, h("h2", {}, "Related cases"), h("ul", { class: "plainlist" }, r.related.map(c => h("li", {}, h("button", { type: "button", class: "link", onclick: () => go("case", c.id) }, `${c.ref} ${c.title}`))))) : null,
        L.email && emailBox(L.email), L.file && fileBox(L.file))),
    r.online?.length ? h("div", { class: "panel stack" }, h("h2", {}, "Online look-ups"), r.online.map(siteBox)) : null];
}
function replyBox(r) {
  const lv = r.level === "none" ? "low" : r.level, t = h("textarea", { rows: 9, "aria-label": "Reply text" });
  const set = k => t.value = C.replies[k][lv].replace(/ ?\({type}\)/, r.types.length ? ` (${r.types[0].name})` : "");
  const s = h("select", { "aria-label": "Language", onchange: () => { set(s.value); note.hidden = s.value === "en"; } }, Object.entries(C.replies).map(([k, v]) => h("option", { value: k }, v.name)));
  const note = h("p", { class: "muted small", hidden: true }, "Ask a fluent speaker to check this translation before your group uses it widely."); set("en");
  return h("div", { class: "panel stack" }, h("div", { class: "row between" }, h("h2", {}, "Reply to send back"), h("div", { class: "row" }, h("div", {}, s), btn("Copy", () => copy(t.value)))), t, note);
}
const kv = o => h("dl", { class: "kv" }, Object.entries(o).filter(([, v]) => v !== null && v !== undefined && v !== "").flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]));
function siteBox(o) {
  const rd = o.rdap || {}, d = o.dns || {}, c = o.cert, yes = v => v === null || v === undefined ? "Unknown" : v ? "Yes" : "No";
  const SVC = { dns: "DNS", rdap: "Registration", urlscan: "urlscan.io", cert: "Certificate", visit: "Page visit", virustotal: "VirusTotal", safebrowsing: "Google Safe Browsing", urlhaus: "URLhaus" };
  return h("div", { class: "stack tight" }, h("h3", { class: "mono" }, o.host, " ", o.official && tag("Official site", "ok")), kv({
    "Registered": rd.registered ? `${rd.registered} (${rd.age_days} days ago)` : null, "Registrar": rd.registrar, "Report abuse to": rd.abuse_email, "IP address": d.a ? d.a.join(", ") || "Does not resolve" : null, "Name servers": d.ns?.join(", "),
    "Can receive e-mail": d.mx ? yes(d.mx.length) : null, "Sender protection": d.spf !== undefined && d.spf !== null ? `SPF ${d.spf ? "set" : "missing"}, DMARC ${d.dmarc ? "set" : d.dmarc === null ? "unknown" : "missing"}` : null,
    "Phishing feeds": o.feeds?.length ? "Listed: " + o.feeds.join(", ") : "Not listed", "VirusTotal": o.virustotal ? `${o.virustotal.malicious} malicious, ${o.virustotal.suspicious} suspicious of ${o.virustotal.total}` : null,
    "Safe Browsing": o.safebrowsing ? (o.safebrowsing.length ? o.safebrowsing.join(", ") : "Not listed") : null, "Certificate": c ? (c.valid ? `Valid, from ${c.issuer}, issued ${c.issued}` + (c.organisation ? `, to ${c.organisation}` : "") : c.error) : null,
    "Page title": o.visit?.page?.title, "Page note": o.visit?.page?.note, "Not available": Object.entries(o.errors || {}).map(([k, v]) => `${SVC[k] || k}: ${v}`).join("; ") }),
    o.visit?.chain?.length ? h("details", { open: o.visit.chain.length > 1 }, h("summary", {}, `Path followed (${o.visit.chain.length} step${o.visit.chain.length > 1 ? "s" : ""})`), h("ol", { class: "steps mono" }, o.visit.chain.map(s => h("li", {}, `${s.status}  ${s.url.replace(/^http/, "hxxp")}`, s.note ? ` (${s.note})` : "")))) : null,
    o.visit?.page?.text && h("details", {}, h("summary", {}, "Text on the page"), h("p", { class: "small pre" }, o.visit.page.text)),
    o.urlscan?.length ? h("details", {}, h("summary", {}, `Seen before on urlscan.io (${o.urlscan.length})`), h("ul", { class: "plainlist" }, o.urlscan.map(u => h("li", {}, h("a", { href: u.link, target: "_blank", rel: "noreferrer noopener" }, `${u.time} ${u.title || "scan"}`))))) : null);
}
const emailBox = e => h("div", { class: "panel stack" }, h("h2", {}, "E-mail details"), kv({ From: e.from, "Reply to": e.reply_to, Subject: e.subject, Date: e.date, SPF: e.auth.spf, DKIM: e.auth.dkim, DMARC: e.auth.dmarc, Attachments: e.attachments.map(a => `${a.name} (${a.kind})`).join(", ") }),
  e.hops.length ? h("details", {}, h("summary", {}, `Route taken (${e.hops.length} servers, first to last)`), h("ol", { class: "steps mono" }, e.hops.map(x => h("li", {}, `${x.from} ${x.ip} ${x.when}`)))) : null);
const fileBox = f => h("div", { class: "panel stack" }, h("h2", {}, "File details"), kv({ Name: f.name, "Really is": f.kind, Size: f.size.toLocaleString() + " bytes", "SHA-256": h("span", { class: "mono" }, f.sha256), Note: f.note }),
  f.permissions.length ? h("details", { open: true }, h("summary", {}, "This app could…"), h("ul", { class: "plainlist" }, f.permissions.map(p => h("li", {}, p.means)))) : null,
  f.contents.length ? h("details", {}, h("summary", {}, "Files inside"), h("p", { class: "mono pre" }, f.contents.join("\n"))) : null);
const typeSel = v => select("type", [["", "Not classified"], ...Object.entries(C.types)], v || "");
function saveCase(L) {
  const r = L.result, d = dialog("Save as case", h("form", { class: "stack", onsubmit: act(async ev => {
    const f = data(ev.target); const c = await api("case/create", { ...f, register: !!f.register, text: L.text, assessment: r }); d.close(); toast(`${c.ref} saved` + (c.registered ? `, ${c.registered} registry entries` : "")); go("case", c.id);
  }) }, h("div", { class: "form2" }, field("Title", h("input", { name: "title", maxlength: 160, placeholder: "Leave blank to name it automatically" })), field("Scam type", typeSel(r.types[0]?.key)), field("How it arrived", select("channel", C.channels.map(c => [c, c || "Not known"]), L.email ? "E-mail" : "")), field("Money lost (S$)", h("input", { name: "loss", inputmode: "decimal", placeholder: "0" }))),
    h("div", { class: "form2" }, field("Person helped", h("input", { name: "person", maxlength: 120 }), "A nickname or initials is enough"), field("How to reach them", h("input", { name: "contact", maxlength: 120 }), "Only if you need to follow up")),
    field("Follow up on", h("input", { name: "followup", type: "date" })),
    Object.keys(r.indicators).length ? h("label", { class: "check" }, h("input", { type: "checkbox", name: "register", checked: r.level === "high" }), h("span", {}, "Add the numbers, sites and accounts found to the scam registry as “suspected”. Untick this if any belong to the victim.")) : null,
    h("div", { class: "row end" }, h("button", { class: "primary" }, "Save case"))));
}

/* ── Dashboard ───────────────────────────────────────────────────────────── */
VIEW.dash = async main => {
  fill(main, head("Dashboard"), h("p", { class: "busy muted" }, "Loading"));
  let s; try { s = await api("stats"); } catch (e) { return toast(e.message, true); }
  const max = Math.max(4, ...s.weeks.map(w => w[1])), W = 640, H = 190, cw = W / 12;
  const lab = d => new Date(d + "T00:00").toLocaleDateString("en-SG", { day: "numeric", month: "short" });
  const chart = h("svg", { viewBox: `0 0 ${W} ${H + 24}`, role: "img", "aria-label": "New cases per week" }, h("line", { class: "axis", x1: 0, x2: W, y1: H, y2: H }),
    s.weeks.flatMap(([d, n], i) => { const bh = n / max * (H - 24), x = i * cw + cw / 2 - 11; return [tipOn(h("rect", { class: "hit", x: i * cw, y: 0, width: cw, height: H, tabindex: 0, "aria-label": `Week of ${lab(d)}: ${n}` }), `Week of ${lab(d)}: ${n} case${n === 1 ? "" : "s"}`),
      n ? h("path", { class: "bar", "pointer-events": "none", d: `M${x} ${H}V${H - bh + 4}q0-4 4-4h14q4 0 4 4V${H}z` }) : "", i % 2 ? "" : h("text", { x: i * cw + cw / 2, y: H + 18, "text-anchor": "middle" }, lab(d))].filter(Boolean); }));
  const bars = (rows, none) => rows.length ? h("div", { class: "bars" }, rows.flatMap(([k, n]) => { const i = h("i"); i.style.width = n / rows[0][1] * 100 + "%"; return [h("span", {}, k), h("span", { class: "t" }, i), h("span", {}, n)]; })) : h("p", { class: "muted" }, none);
  const stat = (n, t) => h("div", {}, h("b", {}, n), h("span", { class: "muted small" }, t));
  fill(main, head("Dashboard", can("volunteer") ? (s.scope === "all" ? "All cases in this copy." : "Cases you opened or were assigned.") : "Case figures are hidden for viewers."), h("div", { class: "stack" },
    h("div", { class: "stats" }, can("volunteer") && [stat(s.open, "Open cases"), stat(s.high, "Open, high risk"), stat(s.total, "All cases"), stat(money(s.loss), "Reported losses")], stat(s.registry, "Registry entries"), stat(s.osint_new, "OSINT items to review")),
    can("volunteer") && h("div", { class: "cols" }, h("div", { class: "panel stack" }, h("h2", {}, "New cases per week"), s.total ? chart : h("div", { class: "empty" }, h("p", {}, "Cases you save will be charted here."), btn("Check a message", () => go("check"), "primary"))),
      h("div", { class: "panel stack" }, h("h2", {}, "Scam types"), bars(s.types, "No cases yet."), h("h2", {}, "How they arrive"), bars(s.channels, "Record the channel when saving a case."))),
    h("div", { class: "cols" }, can("volunteer") && h("div", { class: "panel stack" }, h("h2", {}, "Follow-ups due"), s.due.length ? table(["Case", "Due"], s.due.map(c => h("tr", {}, h("td", {}, h("button", { type: "button", class: "link", onclick: () => go("case", c.id) }, `${c.ref} ${c.title}`)), h("td", { class: "nw" }, c.followup)))) : h("p", { class: "muted" }, "Nothing due in the next 3 days.")),
      h("div", { class: "panel stack" }, h("h2", {}, "Latest scam news"), s.news.length ? h("ul", { class: "plainlist" }, s.news.map(n => h("li", {}, h("a", { href: n.url, target: "_blank", rel: "noreferrer noopener" }, n.title), h("div", { class: "muted small" }, [n.site, when(n.date)].filter(Boolean).join(", "))))) : h("div", {}, h("p", { class: "muted" }, "Run the OSINT scanner to fill this list."), btn("Open scanner", () => go("osint")))))));
};

/* ── Cases ───────────────────────────────────────────────────────────────── */
VIEW.cases = main => {
  const list = h("div", { class: "panel" }), q = h("input", { type: "search", placeholder: "Search every field", "aria-label": "Search cases" }), st = select("s", [["open", "Open cases"], ["", "All cases"], ...Object.entries(STATUS)], "open");
  st.setAttribute("aria-label", "Status");
  const load = async () => { const d = await api("cases", { q: q.value }); const rows = d.cases.filter(c => !st.value || (st.value === "open" ? c.status !== "closed" : c.status === st.value));
    fill(list, table(["Case", "Title", "Risk", "Status", "Owner", "#Loss", "Updated"], rows.map(c => h("tr", {}, h("td", { class: "nw" }, h("button", { type: "button", class: "link", onclick: () => go("case", c.id) }, c.ref)), h("td", { class: "wrap" }, c.title), h("td", {}, levelTag(c.level)), h("td", {}, STATUS[c.status]), h("td", {}, c.owner_name), h("td", { class: "num" }, c.loss ? money(c.loss) : ""), h("td", { class: "nw" }, when(c.updated)))), q.value || st.value !== "open" ? "No cases match." : "No open cases. Check a message, then choose “Save as case”.")); };
  let t; q.oninput = () => { clearTimeout(t); t = setTimeout(act(load), 250); }; st.onchange = act(load);
  const share = () => { const d = dialog("Share cases with another volunteer team", h("p", {}, "Creates one encrypted file with the cases and the registry. Send the passphrase separately, not in the same chat."), h("form", { class: "stack", onsubmit: act(async ev => { const r = await api("bundle/export", data(ev.target)); const b = Uint8Array.from(atob(r.b64), c => c.charCodeAt(0)); save(r.name, b, "application/octet-stream"); d.close(); }) }, field("Passphrase", h("input", { name: "passphrase", type: "password", required: true, minlength: 10, autocomplete: "new-password" }), "At least 10 characters"), h("div", { class: "row end" }, h("button", { class: "primary" }, "Create file")))); };
  const imp = async () => { const f = await pick(".ssb"); const d = dialog("Import shared cases", h("form", { class: "stack", onsubmit: act(async ev => { const r = await api("bundle/import", null, { raw: f, headers: { "X-Passphrase": encodeURIComponent(data(ev.target).passphrase) } }); d.close(); toast(`${r.added} new cases, ${r.updated} updated, ${r.registry} registry entries`); await load(); }) }, h("p", {}, f.name), field("Passphrase", h("input", { name: "passphrase", type: "password", required: true, autocomplete: "off" })), h("div", { class: "row end" }, h("button", { class: "primary" }, "Import")))); };
  fill(main, head("Cases", can("lead") ? "" : "You see the cases you opened or were assigned.", can("lead") && [btn("Export CSV", async () => { const r = await api("cases/export"); save(r.name, r.csv); }), btn("Share", async () => share()), btn("Import shared", imp)], btn("New check", async () => go("check"), "primary")), h("div", { class: "stack" }, h("div", { class: "row" }, h("div", { class: "grow" }, q), h("div", {}, st)), list)); act(load)();
};
VIEW.case = async (main, id) => {
  let d; try { d = await api("case/get", { id }); } catch (e) { toast(e.message, true); return go("cases"); }
  const c = d.case, a = c.assessment, again = () => go("case", id);
  const report = red => async () => { const r = await api("case/report", { id, redact: red }); save(r.name, r.html, "text/html"); };
  const note = h("textarea", { "aria-label": "New note", placeholder: "What did you find out or advise?" });
  fill(main, head(c.title, `${c.ref}, opened ${when(c.created)}, owned by ${d.owner_name}`, btn("Report", report(false)), btn("Report, personal data hidden", report(true)), can("admin") && btn("Delete", async () => confirmDo("Delete this case?", `${c.ref} will be removed for good.`, "Delete case", async () => { await api("case/delete", { id }); go("cases"); }), "danger")),
    h("div", { class: "cols" }, h("div", { class: "stack" },
      h("form", { class: "panel stack", onsubmit: act(async ev => { await api("case/update", { id, ...data(ev.target) }); toast("Case saved"); again(); }) }, h("h2", {}, "Details"), field("Title", h("input", { name: "title", value: c.title, maxlength: 160, required: true })),
        h("div", { class: "form2" }, field("Status", select("status", Object.entries(STATUS), c.status)), field("Scam type", typeSel(c.type)), field("How it arrived", select("channel", C.channels.map(x => [x, x || "Not known"]), c.channel)), field("Money lost (S$)", h("input", { name: "loss", value: c.loss, inputmode: "decimal" })), field("Person helped", h("input", { name: "person", value: c.person })), field("How to reach them", h("input", { name: "contact", value: c.contact })), field("Police report number", h("input", { name: "report_no", value: c.report_no })), field("Follow up on", h("input", { name: "followup", type: "date", value: c.followup })),
          can("lead") && field("Owner", select("owner", [...(d.people.some(p => p.id === c.owner) ? [] : [[c.owner, d.owner_name]]), ...d.people.map(p => [p.id, p.name])], c.owner))), h("div", { class: "row end" }, h("button", { class: "primary" }, "Save changes"))),
      h("div", { class: "panel stack" }, h("h2", {}, "Notes"), c.notes.slice().reverse().map(n => h("div", {}, h("div", { class: "muted small" }, `${when(n.at)}, ${n.by}`), h("div", { class: "pre" }, n.text))), note, h("div", { class: "row end" }, btn("Add note", async () => { await api("case/note", { id, text: note.value }); again(); }))),
      h("div", { class: "panel stack" }, h("div", { class: "row between" }, h("h2", {}, "Evidence fingerprints"), btn("Record a file", async () => { const f = await pick(""); if (f.size > 500e6) throw new Error("Files up to 500 MB only."); const x = await crypto.subtle.digest("SHA-256", await f.arrayBuffer()); await api("case/note", { id, evidence: { name: f.name, size: f.size, sha256: [...new Uint8Array(x)].map(b => b.toString(16).padStart(2, "0")).join("") } }); again(); }, "small")), h("p", { class: "muted small" }, "Stores a fingerprint that shows later whether a file was changed. The file itself is not copied, so keep the original."), c.evidence.map(e => h("div", {}, h("div", {}, e.name), h("div", { class: "mono muted" }, e.sha256)))),
      h("details", { class: "panel" }, h("summary", {}, "History"), h("ul", { class: "plainlist" }, c.history.slice().reverse().map(x => h("li", {}, `${when(x.at)} ${x.by}: ${x.text}`))))),
      h("div", { class: "stack" }, h("div", { class: "verdict " + (a.level || "none") }, h("div", { class: "n" }, a.score || 0, h("small", {}, "/100")), h("div", {}, h("h2", {}, a.label || "Not assessed"), h("p", {}, (a.types || []).map(t => t.name).join(" / ")))),
        d.related.length ? h("div", { class: "panel" }, h("h2", {}, "Shares a number, site or account with"), h("ul", { class: "plainlist" }, d.related.map(r => h("li", {}, h("button", { type: "button", class: "link", onclick: () => go("case", r.id) }, `${r.ref} ${r.title}`))))) : null,
        h("div", { class: "panel stack" }, h("h2", {}, "Original message"), h("div", { class: "pre" }, c.text || "Not recorded")), a.findings?.length ? h("div", { class: "panel stack" }, h("h2", {}, "Warning signs"), signs(a.findings)) : null,
        a.indicators && Object.keys(a.indicators).length ? h("div", { class: "panel stack" }, h("h2", {}, "Numbers, sites and accounts"), kv(Object.fromEntries(Object.entries(a.indicators).map(([k, v]) => [KIND[k], v.join(", ")])))) : null)));
};

/* ── Registry ────────────────────────────────────────────────────────────── */
function regForm(r = {}, done) {
  const d = dialog(r.id ? "Edit registry entry" : "Add to scam registry", h("form", { class: "stack", onsubmit: act(async ev => { await api("registry/save", { ...data(ev.target), ...(r.id ? { kind: r.kind, value: r.value } : {}) }); d.close(); toast("Registry updated"); done?.(); }) },
    r.id ? h("p", { class: "mono" }, r.value) : h("div", { class: "form2" }, field("Kind", select("kind", Object.entries(KIND), r.kind || "phone")), field("Value", h("input", { name: "value", value: r.value || "", required: true }))),
    h("div", { class: "form2" }, field("Status", select("status", Object.entries(REG).filter(([k]) => k !== "confirmed" || can("lead")), r.status || "suspected")), field("Scam type", typeSel(r.type))), field("Note", h("input", { name: "label", value: r.label || "", maxlength: 200, placeholder: "For example: fake DBS SMS, Dec 2026" })), h("div", { class: "row end" }, h("button", { class: "primary" }, "Save"))));
}
VIEW.registry = main => {
  const list = h("div", { class: "panel" }), q = h("input", { type: "search", placeholder: "Search a number, site, account or note", "aria-label": "Search registry" }), k = select("k", [["", "All kinds"], ...Object.entries(KIND)], ""); k.setAttribute("aria-label", "Kind");
  const load = async () => { const d = await api("registry", { q: q.value, kind: k.value }); fill(list, d.total > d.rows.length && h("p", { class: "muted small" }, `Showing the newest ${d.rows.length} of ${d.total}. Search to narrow it down.`), table(["Kind", "Value", "Status", "Type and note", "#Cases", ""], d.rows.map(r => h("tr", {}, h("td", { class: "nw" }, KIND[r.kind]), h("td", { class: "wrap mono" }, r.value), h("td", {}, levelTag({ confirmed: "high", suspected: "medium", cleared: "none" }[r.status], REG[r.status])), h("td", { class: "wrap" }, [C.types[r.type], r.label].filter(Boolean).join(": "), h("div", { class: "muted small" }, `${r.by}, ${when(r.updated)}`)), h("td", { class: "num" }, r.cases || ""), h("td", { class: "num" }, can("volunteer") && btn("Edit", async () => regForm(r, load), "small"), " ", can("lead") && btn("Delete", async () => confirmDo("Delete this entry?", r.value + " will no longer be flagged.", "Delete entry", async () => { await api("registry/delete", { id: r.id }); await load(); }), "small danger")))), q.value || k.value ? "No entries match. That does not mean it is safe." : "No entries yet. Add scam numbers, sites and accounts here and every later check will match against them.")); };
  let t; q.oninput = () => { clearTimeout(t); t = setTimeout(act(load), 250); }; k.onchange = act(load);
  fill(main, head("Scam registry", "Every check is compared with this list automatically.", can("lead") && [btn("Export CSV", async () => { const r = await api("registry/export"); save(r.name, r.csv); }), btn("Import CSV", async () => { const f = await pick(".csv"); const r = await api("registry/import", { csv: await f.text() }); toast(`${r.imported} imported, ${r.failed} skipped`); if (r.failed) dialog("Skipped rows", h("p", { class: "pre" }, r.problems.join("\n"))); await load(); })], can("volunteer") && btn("Add entry", async () => regForm({}, load), "primary")), h("div", { class: "stack" }, h("div", { class: "row" }, h("div", { class: "grow" }, q), h("div", {}, k)), list)); act(load)();
};

/* ── OSINT ───────────────────────────────────────────────────────────────── */
function sourcePicker(m) {
  const box = (name, v, t, on) => h("label", { class: "check" }, h("input", { type: "checkbox", name, value: v, checked: on }), t);
  const custom = m.chosen.filter(k => !Object.values(m.keywords).flat().includes(k));
  const el = h("div", { class: "stack" }, h("fieldset", {}, h("legend", {}, "Sources"), h("div", { class: "keys" }, Object.entries(m.sources).map(([k, v]) => box("src", k, v, m.chosen_sources.includes(k))))),
    Object.entries(m.keywords).map(([g, ks]) => h("details", { open: ks.some(k => m.chosen.includes(k)) }, h("summary", {}, g), h("div", { class: "keys" }, ks.map(k => box("kw", k, k, m.chosen.includes(k)))))), field("Your own keywords", h("input", { name: "own", value: custom.join(", "), placeholder: "Separate with commas" })));
  el.read = () => ({ sources: [...el.querySelectorAll("[name=src]:checked")].map(x => x.value), keywords: [...[...el.querySelectorAll("[name=kw]:checked")].map(x => x.value), ...$("[name=own]", el).value.split(",").map(x => x.trim()).filter(Boolean)] }); return el;
}
VIEW.osint = async main => {
  let m; try { m = await api("osint/meta"); } catch (e) { return toast(e.message, true); }
  const res = h("div", { class: "stack" }), stat = h("div", { class: "panel stack", hidden: true }), picker = sourcePicker(m);
  const q = h("input", { type: "search", placeholder: "Search results", "aria-label": "Search results" }), st = select("s", [["new", "To review"], ["useful", "Useful"], ["dismissed", "Dismissed"], ["", "All"]], "new"), pr = select("p", [["", "Any priority"], ["high", "High"], ["medium", "Medium"], ["low", "Low"]], ""); st.setAttribute("aria-label", "State"); pr.setAttribute("aria-label", "Priority");
  const args = () => ({ q: q.value, state: st.value, priority: pr.value });
  const load = async () => { const d = await api("osint/results", args()); fill(res, h("div", { class: "panel" }, d.rows.length && can("volunteer") && st.value === "new" ? h("div", { class: "row between" }, h("span", { class: "muted" }, `${d.total} to review`), btn("Dismiss all shown", async () => confirmDo("Dismiss these results?", `${d.rows.length} results will move to “Dismissed”.`, "Dismiss", async () => { await api("osint/mark", { ids: d.rows.map(r => r.id), state: "dismissed" }); await load(); }), "small")) : null,
    table(["Priority", "Item", "Found by", ""], d.rows.map(r => h("tr", {}, h("td", {}, levelTag({ high: "high", medium: "medium", low: "none" }[r.priority], { high: "High", medium: "Medium", low: "Low" }[r.priority])), h("td", { class: "wrap" }, h("a", { href: r.url, target: "_blank", rel: "noreferrer noopener" }, r.title), r.snippet && !r.snippet.startsWith(r.title.slice(0, 40)) && h("div", { class: "small" }, r.snippet.slice(0, 260)), h("div", { class: "muted small" }, [r.site, when(r.date), ...r.types].filter(Boolean).join(", ")), Object.entries(r.indicators).flatMap(([k, vs]) => vs.map(v => can("volunteer") ? btn(`${KIND[k]} ${v}: add to registry`, async () => regForm({ kind: k, value: v, label: "OSINT: " + r.title.slice(0, 120) }), "small") : tag(v)))), h("td", { class: "small" }, m.sources[r.source], r.keyword && h("div", { class: "muted" }, r.keyword)), h("td", { class: "nw" }, can("volunteer") && [r.state !== "useful" && btn("Useful", async () => { await api("osint/mark", { ids: [r.id], state: "useful" }); await load(); }, "small"), " ", r.state !== "dismissed" && btn("Dismiss", async () => { await api("osint/mark", { ids: [r.id], state: "dismissed" }); await load(); }, "small")]))), "No results here. Start a scan above."))); };
  let t; q.oninput = () => { clearTimeout(t); t = setTimeout(act(load), 250); }; st.onchange = pr.onchange = act(load);
  let was = false;
  const poll = async () => { let s; try { s = await api("osint/status"); } catch { return; } if (!s.started) return; stat.hidden = false;
    fill(stat, h("div", { class: "row between" }, h("h2", {}, s.running ? "Scanning…" : "Last scan"), h("span", {}, `${s.found} relevant, ${s.new} new`), s.running && can("volunteer") && btn("Stop", async () => api("osint/stop"), "small")), h("progress", { value: s.done, max: s.total || 1 }), h("div", { class: "log", tabindex: 0, "aria-label": "Scan log" }, s.log.map(l => h("div", { class: l.bad ? "bad" : "" }, `${l.t}  ${l.m}`)))); const lg = $(".log", stat); lg.scrollTop = lg.scrollHeight;
    if (was && !s.running) { was = false; act(load)(); } was = s.running; };
  const dorks = h("details", { class: "panel" }, h("summary", {}, "Ready-made search queries (open in your browser)"), h("p", { class: "muted small" }, "Search engines block automated use of these, so they open in a normal browser tab."), Object.entries(m.dorks).map(([g, ds]) => h("div", {}, h("h3", {}, g), h("ul", { class: "plainlist" }, ds.map(x => h("li", {}, h("span", { class: "mono" }, x), " ", h("a", { href: "https://www.google.com/search?q=" + encodeURIComponent(x), target: "_blank", rel: "noreferrer noopener" }, "Google"), " ", h("a", { href: "https://duckduckgo.com/?q=" + encodeURIComponent(x), target: "_blank", rel: "noreferrer noopener" }, "DuckDuckGo")))))));
  fill(main, head("OSINT scanner", "Searches public news, forums and posts for scam reports in Singapore, then sorts them for review." + (m.monitor ? ` Automatic scan every ${m.monitor} h while someone is signed in.` : "")), h("div", { class: "stack" }, can("volunteer") && h("div", { class: "panel stack" }, picker, h("div", { class: "row end" }, btn("Start scan", async () => { await api("osint/start", picker.read()); was = true; await poll(); }, "primary"))), stat, dorks,
    h("div", { class: "row" }, h("div", { class: "grow" }, q), h("div", {}, st), h("div", {}, pr), can("volunteer") && btn("Export CSV", async () => { const r = await api("osint/results", { ...args(), csv: true }); save(r.name, r.csv); })), res));
  act(load)(); poll(); scanTimer = setInterval(poll, 1500);
};

/* ── Tools ───────────────────────────────────────────────────────────────── */
function tool(id, intro, ph, label, render, opt = {}) {
  const inp = opt.big ? h("textarea", { placeholder: ph, rows: 7, "aria-label": ph }) : h("input", { placeholder: ph, "aria-label": ph }), out = h("div", { class: "stack" });
  const run = act(async () => { fill(out, h("p", { class: "busy muted" }, opt.wait || "Checking…")); try { fill(out, render(await api("tool", { tool: id, value: inp.value, visit: true }))); } catch (e) { fill(out); throw e; } });
  return () => h("div", { class: "panel stack" }, h("p", { class: "muted" }, intro), h("form", { class: "stack", onsubmit: run }, h("div", { class: opt.big ? "stack" : "row" }, h("div", { class: "grow" }, inp), h("div", {}, h("button", { class: "primary" }, label)))), out);
}
const inReg = r => r ? h("div", { class: "notice" }, levelTag(r.status === "confirmed" ? "high" : "medium", "In registry: " + REG[r.status]), " ", r.label) : null;
const mini = r => h("div", { class: "verdict " + r.level }, h("div", { class: "n" }, r.score, h("small", {}, "/100")), h("div", {}, h("h2", {}, r.label), h("p", {}, r.official ? "This is an official site." : ADVICE[r.level])));
const textOut = r => { const t = h("textarea", { rows: 8, "aria-label": "Result" }); t.value = r.text; return [r.counts && h("p", {}, Object.keys(r.counts).length ? "Hidden: " + Object.entries(r.counts).map(([k, n]) => `${k} (${n})`).join(", ") : "No personal data patterns found. Names are not detected, so read it through."), t, h("div", { class: "row end" }, btn("Copy", () => copy(t.value)))]; };
VIEW.tools = main => {
  const batch = () => { const t = h("textarea", { rows: 7, placeholder: "One message or link per line", "aria-label": "Messages" }), out = h("div"); let rows = [];
    return h("div", { class: "panel stack" }, h("p", { class: "muted" }, "Check up to 500 messages at once, offline. Paste one per line, or load a CSV with a “text” column. Nothing is saved."), t, h("div", { class: "row end" }, btn("Load CSV", async () => { t.value = await (await pick(".csv,.txt")).text(); }), btn("Check all", async () => { rows = (await api("batch", { csv: t.value })).rows; const n = l => rows.filter(r => r.level === l).length;
      fill(out, h("div", { class: "row between" }, h("p", {}, `${rows.length} checked: ${n("high")} high risk, ${n("medium")} suspicious, ${n("low")} with some signs, ${n("none")} with no known signs.`), btn("Export CSV", async () => save("batch-results.csv", "\ufeff" + [["row", "score", "result", "type", "reasons", "found", "text"], ...rows.map(r => [r.n, r.score, r.label, r.type, r.reasons, r.indicators, r.text])].map(r => r.map(x => { x = String(x); if (/^[=+\-@\t]/.test(x)) x = "'" + x; return '"' + x.replaceAll('"', '""') + '"'; }).join(",")).join("\r\n")))),
        table(["#Row", "Result", "Type", "Message", "Reasons"], rows.slice().sort((a, b) => b.score - a.score).map(r => h("tr", {}, h("td", { class: "num" }, r.n), h("td", {}, levelTag(r.level)), h("td", {}, r.type), h("td", { class: "wrap" }, r.text.slice(0, 180)), h("td", { class: "wrap small" }, r.reasons))))); }, "primary")), out); };
  const qr = () => { const out = h("div", { class: "stack" }); return h("div", { class: "panel stack" }, h("p", { class: "muted" }, "Shows where a QR code leads without opening it."), h("div", {}, btn("Choose a picture", async () => { const f = await pick("image/*"), r = await toPng(f); if (!r.qr) { fill(out); throw new Error("No QR code found. Crop the picture closer to the code."); } const a = await api("analyse", { text: r.qr }); fill(out, h("div", { class: "notice mono" }, r.qr), h("div", { class: "verdict " + a.result.level }, h("div", {}, h("h2", {}, a.result.label), h("p", {}, ADVICE[a.result.level]))), signs(a.result.findings), h("div", {}, btn("Run the full check", async () => { last = { ...a, from: "QR code: " + r.qr }; go("check"); }))); }, "primary")), out); };
  fill(main, head("Tools", "Single checks. To examine a file, e-mail or screenshot, drop it into “Check a message”."), tabs([
    ["domain", "Website", tool("domain", "Checks age, owner records, certificate, phishing lists and the page itself. The site will see this PC's internet address.", "example.com or a full link", "Investigate", r => [mini(r), inReg(r.registry), r.findings.length ? h("div", { class: "panel" }, signs(r.findings)) : null, siteBox(r)], { wait: "Looking it up. This can take up to 45 seconds…" })],
    ["trace", "Expand short link", tool("trace", "Follows a shortened link to its real destination without opening it in your browser.", "https://bit.ly/…", "Expand", r => [r.landed_on ? h("div", { class: "notice" }, "Leads to: ", h("b", { class: "mono" }, r.landed_on)) : h("div", { class: "notice" }, "Stays on the same site."), mini(r), siteBox(r)], { wait: "Following the link…" })],
    ["look", "Lookalike sites", tool("lookalike", "Finds registered imitations of a genuine site, such as misspellings and added words. Newest first.", "dbs.com.sg", "Search", r => [h("p", {}, `${r.live.length} of ${r.checked} possible lookalikes exist. Some may be harmless or owned by the real company.`), table(["Site", "How it differs", "Registered", "Phishing list", ""], r.live.map(x => h("tr", {}, h("td", { class: "wrap mono" }, x.domain), h("td", {}, x.why), h("td", { class: "nw" }, x.registered === undefined ? "Not checked" : x.registered || "Unknown"), h("td", {}, x.feeds.length ? levelTag("high", "Listed") : "No"), h("td", {}, can("volunteer") && btn("Add to registry", async () => regForm({ kind: "domain", value: x.domain, type: "phishing" }), "small")))), "None of the variations exist.")], { wait: "Testing about 260 variations. This can take a minute…" })],
    ["phone", "Phone number", tool("phone", "Shows the country, type of line and what to watch for.", "+65 9123 4567", "Check", r => [inReg(r.registry), kv({ Number: r.number, Country: r.country || "Unknown", Type: r.kind }), h("ul", { class: "plainlist" }, r.notes.map(n => h("li", {}, n))), h("p", { class: "muted small" }, "Reports by the public can be searched in the ScamShield app or by calling 1799.")])],
    ["wallet", "Crypto wallet", tool("wallet", "Checks that an address is real and links to its public transaction history.", "Wallet address", "Check", r => [inReg(r.registry), kv({ Network: r.network || "Not recognised", "Valid address": r.valid ? "Yes" : "No", Note: r.note }), r.valid && h("a", { href: r.explorer, target: "_blank", rel: "noreferrer noopener" }, "Open transaction history")])],
    ["qr", "QR code", qr], ["batch", "Many at once", batch],
    ["redact", "Hide personal data", tool("redact", "Masks NRIC, card numbers, OTPs, phones, e-mails and addresses before you share a message.", "Paste text", "Hide", textOut, { big: true })],
    ["defang", "Make links safe", tool("defang", "Rewrites links as hxxp and [.] so nobody can click them by accident.", "Paste text", "Convert", textOut, { big: true })]]));
};

/* ── Help a victim ───────────────────────────────────────────────────────── */
VIEW.guide = main => {
  const steps = h("div"), show = k => { const p = C.playbooks.find(x => x.key === k); fill(steps, h("div", { class: "panel stack" }, h("h2", {}, p.name), h("ol", { class: "steps" }, p.steps.map(s => h("li", {}, s))), h("div", {}, btn("Copy steps", () => copy(p.name + "\n" + p.steps.map((s, i) => `${i + 1}. ${s}`).join("\n")))))); };
  const sel = h("select", { "aria-label": "What happened", onchange: () => show(sel.value) }, C.playbooks.map(p => h("option", { value: p.key }, p.name))); show("money");
  const nums = g => table(["", "", ""], C.hotlines.filter(x => g.includes(x.group)).map(x => h("tr", {}, h("td", {}, x.name), h("td", { class: "phone" }, x.number), h("td", { class: "small muted" }, x.note))));
  fill(main, head("Help a victim", "The first few minutes matter most when money has moved."), h("div", { class: "cols" }, h("div", { class: "stack" }, h("div", { class: "panel stack" }, h("h2", {}, "First"), h("ol", { class: "steps" }, C.first.map(s => h("li", {}, s))), field("What happened?", sel)), steps),
    h("div", { class: "stack" }, h("div", { class: "panel stack" }, h("h2", {}, "Who to call"), nums(["main"]), h("h2", {}, "Bank fraud hotlines"), nums(["bank"]), nums(["other"]), h("p", { class: "muted small" }, `Bank numbers checked against scamshield.gov.sg on ${C.checked}. Check the official list if one does not work.`)), h("div", { class: "panel stack" }, h("h2", {}, "Official sites"), h("ul", { class: "plainlist" }, C.links.map(l => h("li", {}, h("a", { href: l.url, target: "_blank", rel: "noreferrer noopener" }, l.name))))))),
    h("div", { class: "stack know" }, h("h2", {}, "Know the scams"), h("div", { class: "panel stack" }, Object.entries(C.tips).map(([k, t]) => h("details", {}, h("summary", {}, C.types[k]), h("p", {}, t.what), h("ul", { class: "plainlist" }, t.do.map(x => h("li", {}, x))))))));
};

/* ── Accounts ────────────────────────────────────────────────────────────── */
const roleHelp = { viewer: "Can run checks and search the registry. Cannot see cases.", volunteer: "Also opens cases and sees own or assigned cases.", lead: "Also sees and assigns all cases, confirms registry entries, exports and shares.", admin: "Also manages accounts, settings, backups and the activity log." };
function showTemp(name, pw) { dialog("Temporary password", h("p", {}, `Give this to ${name} in person or by phone. They must choose their own password at first sign-in. It is shown once.`), h("div", { class: "code" }, pw), h("div", { class: "row end" }, btn("Copy", () => copy(pw)))); }
VIEW.users = main => {
  const people = () => { const box = h("div", { class: "stack" }); const load = async () => { const d = await api("users"); fill(box, h("div", { class: "row end" }, btn("Add volunteer", async () => edit(null, load), "primary")), h("div", { class: "panel" }, table(["Name", "Username", "Role", "Status", "Last sign-in", ""], d.users.map(u => h("tr", {}, h("td", {}, u.display), h("td", { class: "mono" }, u.username), h("td", {}, ROLE[u.role]), h("td", {}, !u.active ? tag("Disabled") : u.locked ? levelTag("medium", "Locked") : u.online ? tag("Signed in", "ok") : u.must_change ? tag("Awaiting first sign-in") : tag("Active")), h("td", { class: "nw" }, when(u.last_login) || "Never"), h("td", { class: "nw" }, btn("Edit", async () => edit(u, load), "small"), " ", u.id !== me.id && btn("Reset password", async () => confirmDo("Reset password?", `${u.display} will be signed out and get a temporary password. This also unlocks the account.`, "Reset password", async () => { const r = await api("users/reset", { id: u.id }); await load(); showTemp(u.display, r.password); }), "small"), " ", u.id !== me.id && btn("Delete", async () => confirmDo("Delete this account?", `${u.display} will no longer be able to sign in. Their cases are kept. Disabling is usually better.`, "Delete account", async () => { await api("users/delete", { id: u.id }); await load(); }), "small danger")))))),
    h("div", { class: "panel" }, h("h2", {}, "What each role can do"), kv(Object.fromEntries(Object.entries(roleHelp).map(([k, v]) => [ROLE[k], v]))))); }; act(load)(); return box; };
  const edit = (u, load) => { const d = dialog(u ? "Edit account" : "Add volunteer", h("form", { class: "stack", onsubmit: act(async ev => { const f = data(ev.target); if (u) { await api("users/update", { id: u.id, ...f, active: !!f.active }); d.close(); toast("Account saved"); if (u.id === me.id) return boot(); await load(); } else { const r = await api("users/create", f); d.close(); await load(); showTemp(f.display, r.password); } }) }, field("Name", h("input", { name: "display", value: u?.display || "", required: true, maxlength: 80 })), !u && field("Username", h("input", { name: "username", required: true, autocapitalize: "none" }), "Small letters, digits, dot or dash"), field("Role", select("role", Object.entries(ROLE).map(([k, v]) => [k, `${v}: ${roleHelp[k]}`]), u?.role || "volunteer")), u && h("label", { class: "check" }, h("input", { type: "checkbox", name: "active", checked: u.active }), "Account is active"), h("div", { class: "row end" }, h("button", { class: "primary" }, u ? "Save" : "Create account")))); };
  const log = () => { const box = h("div", { class: "panel stack" }); act(async () => { const d = await api("audit"); fill(box, h("div", { class: "row between" }, h("p", {}, d.intact ? "The log is complete and has not been altered." : "Warning: entries in this log were changed or removed outside the app."), levelTag(d.intact ? "none" : "high", d.intact ? "Intact" : "Altered")), table(["When", "Who", "Action", "Details"], d.rows.map(r => h("tr", {}, h("td", { class: "nw" }, when(r[1])), h("td", {}, r[2]), h("td", { class: "mono" }, r[3]), h("td", { class: "wrap" }, r[4]))))); })(); return box; };
  fill(main, head("Accounts", "Give each volunteer their own sign-in. Never share one."), tabs([["people", "People", people], ["log", "Activity log", log]]));
};
VIEW.me = main => fill(main, head("My account", `${me.display}, ${ROLE[me.role].toLowerCase()}`), h("form", { class: "panel stack", onsubmit: act(async ev => { const b = data(ev.target); if (b.new !== b.confirm) throw new Error("The two new passwords do not match."); await api("password", b); ev.target.reset(); toast("Password changed. Other windows were signed out."); }) }, h("h2", {}, "Change password"), h("div", { class: "form2" }, field("Current password", h("input", { name: "current", type: "password", required: true, autocomplete: "current-password" })), field("New password", h("input", { name: "new", type: "password", required: true, minlength: 10, autocomplete: "new-password" })), field("New password again", h("input", { name: "confirm", type: "password", required: true, autocomplete: "new-password" }))), h("div", { class: "row end" }, h("button", { class: "primary" }, "Change password"))));

/* ── Settings ────────────────────────────────────────────────────────────── */
VIEW.settings = async main => {
  let s, m; try { [s, m] = await Promise.all([api("settings"), api("osint/meta")]); } catch (e) { return toast(e.message, true); }
  const reload = () => go("settings"), KEYS = { virustotal: ["VirusTotal", "https://www.virustotal.com/gui/my-apikey"], safebrowsing: ["Google Safe Browsing", "https://developers.google.com/safe-browsing/v4/get-started"], urlhaus: ["URLhaus (abuse.ch)", "https://auth.abuse.ch/"] }, picker = sourcePicker(m);
  const mon = select("monitor", [["0", "Off"], ["1", "Every hour"], ["3", "Every 3 hours"], ["6", "Every 6 hours"], ["12", "Every 12 hours"], ["24", "Once a day"]], String(s.monitor));
  const feeds = f => table(["Phishing list", "#Sites", "Updated"], Object.entries(f).map(([k, v]) => h("tr", {}, h("td", {}, { openphish: "OpenPhish", phishing_army: "Phishing Army" }[k], v.error && h("div", { class: "small muted" }, v.error)), h("td", { class: "num" }, v.count.toLocaleString()), h("td", { class: "nw" }, when(v.updated) || "Never")))), fbox = h("div", {}, feeds(s.feeds));
  fill(main, head("Settings"), h("div", { class: "cols" }, h("div", { class: "stack" },
    h("form", { class: "panel stack", onsubmit: act(async ev => { await api("settings/save", data(ev.target)); toast("Saved. The time limit applies from the next sign-in."); await boot(); }) }, h("h2", {}, "General"), field("Team name", h("input", { name: "org", value: s.org, maxlength: 80 }), "Shown in the menu and on reports"), field("Sign out after (minutes idle)", h("input", { name: "idle", type: "number", min: 5, max: 240, value: s.idle })), h("div", { class: "row end" }, h("button", { class: "primary" }, "Save"))),
    h("div", { class: "panel stack" }, h("h2", {}, "Automatic OSINT scan"), h("p", { class: "muted" }, "Runs while the app is open and someone is signed in."), field("How often", mon), h("details", {}, h("summary", {}, "Sources and keywords"), picker), h("div", { class: "row end" }, btn("Save", async () => { await api("settings/save", { monitor: mon.value, ...picker.read() }); toast("Saved"); }, "primary")))),
    h("div", { class: "stack" }, h("div", { class: "panel stack" }, h("div", { class: "row between" }, h("h2", {}, "Phishing lists"), btn("Update now", async () => { const r = await api("feeds/update"); fill(fbox, feeds(r.feeds)); toast("Lists updated"); }, "small")), h("p", { class: "muted" }, "Downloaded when you sign in if older than 12 hours. Links are matched on this PC."), fbox),
      h("form", { class: "panel stack", onsubmit: act(async ev => { const f = data(ev.target); await api("settings/save", { keys: Object.fromEntries(Object.entries(f).filter(([, v]) => v)) }); toast("Keys saved, encrypted"); reload(); }) }, h("h2", {}, "Extra look-up services (optional)"), h("p", { class: "muted" }, "Everything works without these. Each needs your own free key, and receives the site name or link being checked."), Object.entries(KEYS).map(([k, [n, u]]) => field(n, h("input", { name: k, type: "password", autocomplete: "off", placeholder: s.keys[k] ? "Saved. Type to replace." : "Not set" }), h("span", {}, h("a", { href: u, target: "_blank", rel: "noreferrer noopener" }, "Get a key")))), h("div", { class: "row end" }, Object.values(s.keys).some(Boolean) && btn("Remove all keys", async () => { await api("settings/save", { keys: { virustotal: "", safebrowsing: "", urlhaus: "" } }); reload(); }, "danger"), h("button", { class: "primary" }, "Save keys"))),
      h("div", { class: "panel stack" }, h("div", { class: "row between" }, h("h2", {}, "Backup"), btn("Back up now", async () => { const r = await api("backup"); toast("Backup saved: " + r.path); reload(); }, "small")), h("p", { class: "muted" }, "One automatic copy a day, last 7 kept. Copies stay encrypted. To restore: exit the program, then replace scamsniffer.db in the data folder with a copy renamed to that name. If scamsniffer.db-wal or scamsniffer.db-shm are there, move them away too."), h("div", { class: "mono" }, s.folder + "\\backups"), s.backups.length ? h("ul", { class: "plainlist mono" }, s.backups.map(b => h("li", {}, b))) : null),
      h("form", { class: "panel stack", onsubmit: act(async ev => { const r = await api("recovery/new", data(ev.target)); dialog("New recovery code", h("p", {}, "The old code no longer works. Write this down and keep it away from this PC."), h("div", { class: "code" }, r.code)); ev.target.reset(); }) }, h("h2", {}, "Recovery code"), field("Your password", h("input", { name: "current", type: "password", required: true, autocomplete: "current-password" })), h("div", { class: "row end" }, h("button", {}, "Make a new code"))))));
};

document.documentElement.dataset.theme = localStorage.theme || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
boot().catch(e => fill($("#app"), h("div", { class: "gate" }, h("div", { class: "panel" }, h("h1", {}, "Could not start"), h("p", {}, e.message)))));
