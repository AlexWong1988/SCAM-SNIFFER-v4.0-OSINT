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
const STATUS = { new: "New", ready: "Ready to report", reported: "Reported to police form", removed: "Removed or offline", dismissed: "Dismissed" };
let me = null, org = "", C = null, page = "search", timer = null, last = null, lastUser = null;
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
  open(first || items[0][0]); const el = h("div", {}, bar, body); el.openTab = open; return el;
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
  if (me && me.id !== lastUser) { lastUser = me.id; page = "search"; last = null; }  // never show one person's work to the next
  org = s.org; clearInterval(timer);
  if (!s.setup) return gate("setup");
  if (!me) return gate("login");
  if (me.must_change) return gate("change");
  C = await api("content");
  timer = setInterval(async () => { try { const p = await api("ping"); if (!p.signed_in && me) { me = null; clearInterval(timer); gate("login", "You were signed out because the app was idle."); } } catch { /* shown on next action */ } }, 30000);
  page = can("volunteer") || !["cases", "case", "report"].includes(page) ? page : "search"; if (page === "case") page = "cases"; go(page);
}
const PAGES = { search: ["Search", "viewer"], cases: ["Findings", "volunteer"], report: ["Report", "volunteer"], check: ["Check an item", "viewer"], tools: ["Forensic tools", "viewer"], registry: ["Scam registry", "viewer"], dash: ["Dashboard", "viewer"], guide: ["Handy info", "viewer"], users: ["Accounts", "admin"], settings: ["Settings", "admin"] };
let scanTimer = null;
function go(p, arg) {
  page = PAGES[p] || p === "me" || p === "case" ? p : "search"; clearInterval(scanTimer); document.querySelectorAll("dialog").forEach(d => d.close()); $("#tip").hidden = true;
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
  const msg = h("textarea", { id: "msg", "aria-label": "Message to check", placeholder: "Paste the text of a post, ad or message, a link, a number or full e-mail headers.\nYou can also paste or drop a screenshot, QR code, .eml, PDF, Office or APK file here." });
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
      return check({ files: [f], from: qr ? "QR code: " + qr : "Text read from a screenshot. Compare it with the original, as reading errors can hide signs." });
    }
    if (f.size > 60e6) throw new Error("That file is too large (60 MB maximum).");
    state("Examining " + f.name + " without opening it…");
    try { last = { ...await api("file?name=" + encodeURIComponent(f.name), null, { raw: f }), files: [f] }; } catch (e) { fill(out); throw e; }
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
  fill(main, head("Check an item", "Not sure if something you saw is a scam? Paste it, and every check runs automatically."), h("div", { class: "stack" }, box, out));
  if (last) { msg.value = last.text || ""; show(false); }
  msg.focus();
};
const strength = w => w >= .55 ? ["high", "Strong"] : w >= .3 ? ["medium", "Medium"] : ["low", "Minor"];
const signs = fs => { const seen = new Set(); return h("ul", { class: "signs" }, fs.filter(f => !seen.has(f.title + f.evidence) && seen.add(f.title + f.evidence)).map(f => h("li", {}, h("div", {}, levelTag(...strength(f.weight))), h("div", {}, h("h3", {}, f.title), h("div", {}, f.why), f.evidence && h("div", { class: "ev" }, "Found: " + f.evidence))))); };
const ADVICE = { high: "Strong signs of a scam. Record it with a screenshot, then report it.", medium: "Worth recording. Look for more evidence before you report it.", low: "Not enough to call it a scam. Look for more evidence.", none: "This does not mean it is safe. New scams may not match any known pattern." };
function result(L, pending) {
  const r = L.result, types = r.types.map(t => t.name).join(" / ");
  const inds = Object.entries(r.indicators).flatMap(([k, vs]) => vs.map(v => [k, v]));
  return [
    h("div", { class: "verdict " + r.level }, h("div", { class: "n" }, r.score, h("small", {}, "/100")), h("div", { class: "grow" }, h("h2", {}, r.label + (types ? ": " + types : "")), h("p", {}, ADVICE[r.level]), pending && h("p", {}, h("span", { class: "busy" }, "Online checks are still running…"))),
      can("volunteer") && btn("Record as finding", async () => findForm({ text: L.text, assessment: r, type: r.types[0]?.key, link: r.links.find(l => !l.official)?.url, account: r.indicators.telegram?.[0], channel: L.email ? "E-mail" : "", files: L.files || [] }), "primary")),
    L.from && h("div", { class: "notice" }, L.from),
    r.skipped ? h("div", { class: "notice" }, `Only the first 5 sites were looked up online. ${r.skipped} more were checked offline.`) : null,
    h("div", { class: "cols" },
      h("div", { class: "panel stack" }, h("h2", {}, "Why"), r.findings.length ? signs(r.findings) : h("p", { class: "muted" }, "No known warning signs matched."),
        r.quoted.length ? h("p", { class: "muted small" }, "Ignored because the text warns against it: “" + r.quoted.join("”, “") + "”") : null),
      h("div", { class: "stack" },
        inds.length ? h("div", { class: "panel stack" }, h("h2", {}, "Numbers, sites and accounts found"), table(["Kind", "Value", ""], inds.map(([k, v]) => { const m = r.matches.find(x => x.kind === k && x.value === v); return h("tr", {}, h("td", { class: "nw" }, KIND[k]), h("td", { class: "wrap mono" }, v, m && h("div", {}, levelTag(m.status === "confirmed" ? "high" : "medium", "In registry: " + REG[m.status]))), h("td", { class: "num" }, can("volunteer") && !m && btn("Add to registry", () => regForm({ kind: k, value: v, type: r.types[0]?.key }), "small"))); }))) : null,
        ["NRIC/FIN", "Card number", "OTP/password", "Address"].some(k => r.personal[k]) ? h("div", { class: "notice" }, "May contain the victim's personal data: " + Object.entries(r.personal).filter(([k]) => !["Phone", "Email"].includes(k)).map(([k, n]) => `${k} (${n})`).join(", ") + ". Hide it before sharing (Tools → Hide personal data).") : null,
        r.related?.length ? h("div", { class: "panel" }, h("h2", {}, "Related findings"), h("ul", { class: "plainlist" }, r.related.map(c => h("li", {}, h("button", { type: "button", class: "link", onclick: () => go("case", c.id) }, `${c.ref} ${c.title}`))))) : null,
        L.email && h("div", { class: "panel" }, emailBox(L.email)), L.file && h("div", { class: "panel" }, fileBox(L.file)), h("details", { class: "panel" }, h("summary", {}, "Reply to someone who asked you about this"), replyBox(r)))),
    r.online?.length ? h("div", { class: "panel stack" }, h("h2", {}, "Online look-ups"), r.online.map(siteBox)) : null];
}
function replyBox(r) {
  const lv = r.level === "none" ? "low" : r.level, t = h("textarea", { rows: 9, "aria-label": "Reply text" });
  const set = k => t.value = C.replies[k][lv].replace(/ ?\({type}\)/, r.types.length ? ` (${r.types[0].name})` : "");
  const s = h("select", { "aria-label": "Language", onchange: () => { set(s.value); note.hidden = s.value === "en"; } }, Object.entries(C.replies).map(([k, v]) => h("option", { value: k }, v.name)));
  const note = h("p", { class: "muted small", hidden: true }, "Ask a fluent speaker to check this translation before your group uses it widely."); set("en");
  return h("div", { class: "stack" }, h("div", { class: "row between" }, h("div", { class: "row" }, h("div", {}, s), btn("Copy", () => copy(t.value)))), t, note);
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
const emailBox = e => h("div", { class: "stack" }, h("h2", {}, "E-mail details"), kv({ From: e.from, "Reply to": e.reply_to, Subject: e.subject, Date: e.date, SPF: e.auth.spf, DKIM: e.auth.dkim, DMARC: e.auth.dmarc, Attachments: e.attachments.map(a => `${a.name} (${a.kind})`).join(", ") }),
  e.hops.length ? h("details", {}, h("summary", {}, `Route taken (${e.hops.length} servers, first to last)`), h("ol", { class: "steps mono" }, e.hops.map(x => h("li", {}, `${x.from} ${x.ip} ${x.when}`)))) : null);
const fileBox = f => h("div", { class: "stack" }, h("h2", {}, "File details"), kv({ Name: f.name, "Really is": f.kind, Size: f.size.toLocaleString() + " bytes", "SHA-256": h("span", { class: "mono" }, f.sha256), Note: f.note }),
  f.permissions.length ? h("details", { open: true }, h("summary", {}, "This app could…"), h("ul", { class: "plainlist" }, f.permissions.map(p => h("li", {}, p.means)))) : null,
  f.contents.length ? h("details", {}, h("summary", {}, "Files inside"), h("p", { class: "mono pre" }, f.contents.join("\n"))) : null);

/* ── Search: patrols, platforms, automatic scan ──────────────────────────── */
const PIC = /\.(png|jpe?g|webp|gif)$/i;
async function dhash(blob) {
  const im = await createImageBitmap(blob), c = h("canvas", { width: 9, height: 8 }), x = c.getContext("2d", { willReadFrequently: true });
  x.fillStyle = "#fff"; x.fillRect(0, 0, 9, 8); x.drawImage(im, 0, 0, 9, 8); const d = x.getImageData(0, 0, 9, 8).data, g = i => d[i * 4] * .3 + d[i * 4 + 1] * .59 + d[i * 4 + 2] * .11;
  let s = ""; for (let r = 0; r < 8; r++) { let b = 0; for (let i = 0; i < 8; i++) b = b * 2 + (g(r * 9 + i) > g(r * 9 + i + 1) ? 1 : 0); s += b.toString(16).padStart(2, "0"); } return s;
}
async function addFile(id, f, source = "") {
  if (f.size > 25e6) throw new Error("Files up to 25 MB can be stored.");
  const dh = f.type.startsWith("image/") ? await dhash(f).catch(() => "") : "";
  await api("evidence/add?" + new URLSearchParams({ id, name: f.name || "screenshot.png", dhash: dh, source }), null, { raw: f });
}
const stamp = () => { const d = new Date(); d.setMinutes(d.getMinutes() - d.getTimezoneOffset()); return d.toISOString().slice(0, 16); };
const typeSel = v => select("type", [["", "Not classified"], ...Object.entries(C.types)], v || "");
const chanSel = v => select("channel", C.channels.map(x => [x, x || "Choose…"]), v || "");
/** Box that collects files by paste, drop or picker. */
function fileBin(files = []) {
  const list = h("ul", { class: "plainlist" }), draw = () => fill(list, files.map((f, i) => h("li", {}, f.name || "screenshot.png", " ", h("button", { type: "button", class: "link small", onclick: () => { files.splice(i, 1); draw(); } }, "remove"))));
  const add = fs => { [...fs].forEach((f, i) => files.push(f.name && f.name !== "image.png" ? f : new File([f], `screenshot-${stamp().replace(/\D/g, "")}-${files.length + 1}.png`, { type: f.type }))); draw(); };
  const box = h("div", { class: "bin", tabindex: 0 }, h("span", {}, "Paste (Ctrl+V) or drop screenshots here, or "), h("button", { type: "button", class: "link", onclick: act(async () => add([await pick("")])) }, "choose a file"), list);
  box.addEventListener("dragover", e => e.preventDefault()); box.addEventListener("drop", e => { e.preventDefault(); e.stopPropagation(); add(e.dataTransfer.files); });
  box.onpasteFiles = add; box.files = files; draw(); return box;
}
/** The one form used to record a finding, prefilled from wherever the volunteer is. */
function findForm(p = {}) {
  const bin = fileBin([...(p.files || [])]);
  const inds = Object.keys(p.assessment?.indicators || {}).length || p.link || p.account;
  const d = dialog("Record a finding", h("form", { class: "stack", onsubmit: act(async ev => {
    const f = data(ev.target);
    if (!f.link && !f.account && !f.text && !f.summary && !bin.files.length) throw new Error("Add at least a link, account name, text or screenshot.");
    const c = await api("case/create", { ...f, register: !!f.register, assessment: p.assessment || {} }); let failed = 0;
    for (const x of bin.files) { try { await addFile(c.id, x); } catch (e) { failed++; toast(`${x.name}: ${e.message}`, true); } }
    if (p.osint) await api("osint/mark", { ids: [p.osint], state: "useful" });
    d.close(); if (!failed) toast(`${c.ref} recorded`); go("case", c.id);
  }) },
    h("div", { class: "form2" }, field("Platform", chanSel(p.channel)), field("Date and time seen", h("input", { name: "seen", type: "datetime-local", value: p.seen || stamp() }))),
    field("Web address", h("input", { name: "link", value: p.link || "", spellcheck: "false" }), "Copy it from the address bar, or use the post's Share > Copy link"),
    h("div", { class: "form2" }, field("Account, page or seller name", h("input", { name: "account", value: p.account || "" })), field("Suspected type", typeSel(p.type))),
    field("What did you see?", h("textarea", { name: "summary", rows: 3, value: p.summary || "", placeholder: "Facts only. For example: ad uses a minister's photo and promises 30% weekly returns." })),
    field("Text of the post or message", h("textarea", { name: "text", rows: 3, value: p.text || "" }), "Optional. Used to detect the scam type, numbers and links"), bin,
    inds ? h("label", { class: "check" }, h("input", { type: "checkbox", name: "register", checked: p.assessment?.level === "high" }), "Add the numbers, sites and accounts to the scam registry as “suspected”") : null,
    h("div", { class: "row end" }, h("button", { class: "primary" }, "Save finding"))));
  d.addEventListener("paste", e => { const f = [...e.clipboardData.files]; if (f.length) { e.preventDefault(); bin.onpasteFiles(f); } });
}
const captureTo = (url, id) => async () => {
  const d = dialog("Capture this page?", h("p", {}, "Saves a picture, the page source, the server's reply, address, certificate and time, each with a fingerprint."), h("p", { class: "mono" }, url), h("p", { class: "muted" }, "The site will see this PC's internet address. The page opens in a temporary browser that is deleted afterwards."),
    h("div", { class: "row end" }, h("button", { type: "button", onclick: () => d.close() }, "Cancel"), btn("Capture", async () => { toast("Capturing. This takes up to 40 seconds…"); const r = await api("capture", { url, id }); d.close(); const e = Object.values(r.errors); toast(e.length ? "Captured without a picture: " + e.join("; ") + ". Take a screenshot yourself." : "Page captured", e.length > 0); go("case", r.id); }, "primary")));
};
function patrolBar(onchange) {
  const el = h("div", { class: "panel" }); let tick;
  const showText = (t, title) => { const a = h("textarea", { rows: 12, "aria-label": "Patrol report" }); a.value = t; dialog(title, a, h("div", { class: "row end" }, btn("Copy", () => copy(a.value)), waBtn(() => a.value))); };
  const draw = async (body = {}) => { const r = await api("patrol", body), p = r.active; el.patrol = p; clearInterval(tick);
    const time = h("b", {}), upd = () => { if (!time.isConnected && time.dataset.on) return clearInterval(tick); time.dataset.on = 1; const m = Math.floor((Date.now() - new Date(p.start)) / 60000); time.textContent = m >= 60 ? `${Math.floor(m / 60)} h ${m % 60} min` : `${m} min`; };
    fill(el, h("div", { class: "row between" }, p ? h("div", {}, h("h2", {}, "Patrol in progress"), h("span", { class: "muted" }, time, `, ${p.searches.length} searches, ${p.findings.length} findings`)) : h("div", {}, h("h2", {}, "Start a patrol"), h("span", { class: "muted" }, "Keeps a record of where you searched, for how long, and what you found.")),
      h("div", { class: "row" }, r.past.length ? btn("Past patrols", async () => dialog("Past patrols", table(["Start", "Volunteer", "#Searches", "#Findings", ""], r.past.map(x => h("tr", {}, h("td", { class: "nw" }, when(x.start)), h("td", {}, x.name), h("td", { class: "num" }, x.searches.length), h("td", { class: "num" }, x.refs.length), h("td", {}, btn("Report", async () => showText(x.text, "Patrol report"), "small"))))))) : null,
        p ? btn("End patrol", async () => { const note = h("input", { "aria-label": "Note" }); const d = dialog("End patrol", field("Anything to add? (optional)", note), h("div", { class: "row end" }, btn("End patrol", async () => { d.close(); const x = await draw({ do: "stop", note: note.value }); if (x.ended) showText(x.ended.text, "Patrol report"); }, "primary"))); }) : btn("Start patrol", async () => draw({ do: "start" }), "primary")))); if (p) { upd(); tick = setInterval(upd, 20000); } onchange?.(p); return r; };
  el.search = (where, q) => { if (el.patrol) draw({ do: "search", where, q }).catch(e => toast(e.message, true)); }; el.start = draw; return el;
}
const waBtn = get => h("button", { type: "button", onclick: () => window.open("https://wa.me/?text=" + encodeURIComponent(get().slice(0, 6000)), "_blank", "noopener,noreferrer") }, "Open in WhatsApp");
const ext = (u, t) => h("a", { href: /^https?:\/\//.test(u) ? u : "#", target: "_blank", rel: "noreferrer noopener" }, t);
VIEW.search = async main => {
  let m; try { m = await api("osint/meta"); } catch (e) { return toast(e.message, true); }
  const bar = can("volunteer") ? patrolBar() : null;
  const byHand = () => {
    const q = h("input", { placeholder: "Words a scammer would use", "aria-label": "Search words" }), sug = h("div", { class: "row" }), th = h("select", { "aria-label": "Scam theme" }, Object.keys(m.themes).map(k => h("option", {}, k)));
    const set = () => { fill(sug, m.themes[th.value].map(s => h("button", { type: "button", class: "small", onclick: () => { q.value = s; } }, s))); q.value = m.themes[th.value][0]; }; th.onchange = set; set();
    const open = (n, u) => { if (!q.value.trim()) return toast("Type some search words first.", true); window.open(u.replace("{q}", encodeURIComponent(q.value.trim())), "_blank", "noopener,noreferrer"); bar?.search(n, q.value.trim()); };
    return h("div", { class: "stack" }, h("div", { class: "panel stack" }, h("div", { class: "form2" }, field("Scam theme", th), field("Search words", q)), sug, h("h3", {}, "Open the search on"), h("div", { class: "plats" }, m.platforms.map(([n, u, note]) => h("button", { type: "button", onclick: () => open(n, u) }, n, note && h("span", { class: "muted small" }, note)))),
      h("p", { class: "muted small" }, "Each button opens a normal browser tab, because these platforms do not allow automated searching. Some need you to be signed in to your own account.")),
      h("details", { class: "panel" }, h("summary", {}, "Advanced search queries"), Object.entries(m.dorks).map(([g, ds]) => h("div", {}, h("h3", {}, g), h("ul", { class: "plainlist" }, ds.map(x => h("li", {}, h("span", { class: "mono" }, x), " ", h("button", { type: "button", class: "link small", onclick: () => { window.open("https://www.google.com/search?q=" + encodeURIComponent(x), "_blank", "noopener,noreferrer"); bar?.search("Google", x); } }, "Search Google"))))))));
  };
  const auto = () => {
    const stat = h("div", { class: "panel stack", hidden: true }), picker = sourcePicker(m); let was = false; clearInterval(scanTimer);
    const poll = async () => { if (!stat.isConnected && was !== null && stat.dataset.on) return clearInterval(scanTimer); stat.dataset.on = 1; let s; try { s = await api("osint/status"); } catch { return; } if (!s.started) return; stat.hidden = false;
      fill(stat, h("div", { class: "row between" }, h("h2", {}, s.running ? "Scanning…" : "Last scan"), h("span", {}, `${s.found} relevant, ${s.new} new`), s.running ? can("volunteer") && btn("Stop", async () => api("osint/stop"), "small") : btn("See results", async () => tb.openTab("results"), "primary small")), h("progress", { value: s.done, max: s.total || 1 }), h("div", { class: "log", tabindex: 0, "aria-label": "Scan log" }, s.log.map(l => h("div", { class: l.bad ? "bad" : "" }, `${l.t}  ${l.m}`)))); const lg = $(".log", stat); lg.scrollTop = lg.scrollHeight; was = s.running; };
    setTimeout(poll); scanTimer = setInterval(poll, 1500);
    return h("div", { class: "stack" }, can("volunteer") && h("div", { class: "panel stack" }, h("p", { class: "muted" }, "Looks for fake Singapore bank and agency sites, and for scam posts and news." + (m.monitor ? ` Also runs by itself every ${m.monitor} h while someone is signed in.` : " Can run by itself: see Settings.")), picker, h("div", { class: "row end" }, btn("Start scan", async () => { const r = picker.read(); await api("osint/start", r); bar?.search("Automatic scan", r.sources.length + " sources"); await poll(); }, "primary"))), stat);
  };
  const results = () => {
    const box = h("div", { class: "stack" }), q = h("input", { type: "search", placeholder: "Search results", "aria-label": "Search results" }), kd = select("k", [["site", "Suspicious sites"], ["post", "Posts and forums"], ["news", "News and advisories"], ["", "Everything"]], "site"), st = select("s", [["new", "To review"], ["useful", "Used"], ["dismissed", "Dismissed"], ["", "All"]], "new"); kd.setAttribute("aria-label", "Kind"); st.setAttribute("aria-label", "State");
    const args = () => ({ q: q.value, state: st.value, kind: kd.value }), mark = (ids, state) => async () => { await api("osint/mark", { ids, state }); await load(); };
    const load = async () => { const d = await api("osint/results", args()); [...kd.options].forEach(o => { if (o.value) o.textContent = `${{ site: "Suspicious sites", post: "Posts and forums", news: "News and advisories" }[o.value]} (${d.count[o.value]})`; });
      fill(box, h("div", { class: "panel" }, kd.value === "site" && d.rows.length ? h("p", { class: "muted" }, "These names look like Singapore brands. Some belong to harmless companies with a similar name, so investigate before you report.") : null, d.rows.length && can("volunteer") && st.value === "new" ? h("div", { class: "row between" }, h("span", { class: "muted" }, `${d.total} to review`), btn("Dismiss all shown", async () => confirmDo("Dismiss these results?", `${d.rows.length} results will move to “Dismissed”.`, "Dismiss", mark(d.rows.map(r => r.id), "dismissed")), "small")) : null,
        table(["Priority", "Item", ""], d.rows.map(r => { const site = r.kind === "site", host = site ? r.title : ""; return h("tr", {}, h("td", {}, levelTag({ high: "high", medium: "medium", low: "none" }[r.priority], { high: "High", medium: "Medium", low: "Low" }[r.priority])), h("td", { class: "wrap" }, site ? h("b", { class: "mono" }, host.replaceAll(".", "[.]")) : ext(r.url, r.title), r.snippet && !r.snippet.startsWith(r.title.slice(0, 40)) && h("div", { class: "small" }, r.snippet.slice(0, 260)), h("div", { class: "muted small" }, [m.sources[r.source], !site && r.site, when(r.date)].filter(Boolean).join(", "))),
          h("td", { class: "acts" }, site && btn("Investigate", async () => go("tools", { tool: "domain", value: host }), "small"), can("volunteer") && [site && btn("Capture", captureTo(r.url), "small"), btn("Record", async () => findForm(site ? { osint: r.id, channel: "Website", link: r.url, type: "phishing", summary: r.snippet } : { osint: r.id, channel: r.source === "bluesky" ? "Other" : r.source === "facebook" ? "Facebook" : r.source === "telegram" ? "Telegram" : "Forum / Reddit", link: r.url, text: r.title + "\n" + r.snippet }), "small"), r.state !== "dismissed" && btn("Dismiss", mark([r.id], "dismissed"), "small")])); }), "Nothing here. Run an automatic scan first, or choose another list."))); };
    let t; q.oninput = () => { clearTimeout(t); t = setTimeout(act(load), 250); }; st.onchange = kd.onchange = act(load); act(load)();
    return h("div", { class: "stack" }, h("div", { class: "row" }, h("div", {}, kd), h("div", {}, st), h("div", { class: "grow" }, q), can("volunteer") && btn("Export CSV", async () => { const r = await api("osint/results", { ...args(), csv: true }); save(r.name, r.csv); })), box);
  };
  const tb = tabs([["hand", "Search by hand", byHand], ["auto", "Automatic scan", auto], ["results", "Scan results", results]]);
  fill(main, head("Search", "Look for scams in public places, then record what you find.", can("volunteer") && btn("Record a finding", async () => findForm(), "primary")), h("div", { class: "stack" }, bar, h("details", { class: "panel", open: !localStorage.rules, ontoggle: e => { if (!e.target.open) localStorage.rules = "1"; } }, h("summary", {}, "Rules of patrol"), h("ol", { class: "steps" }, C.rules.map(r => h("li", {}, r))), h("p", { class: "muted small" }, "Based on the Cyber Citizens on Patrol guidance from SPF and NCPC. Your own Code of Conduct comes first.")), tb));
  bar && act(() => bar.start())();
};

/* ── Dashboard ───────────────────────────────────────────────────────────── */
VIEW.dash = async main => {
  fill(main, head("Dashboard"), h("p", { class: "busy muted" }, "Loading"));
  let s; try { s = await api("stats"); } catch (e) { return toast(e.message, true); }
  const max = Math.max(4, ...s.weeks.map(w => w[1])), W = 640, H = 190, cw = W / 12;
  const lab = d => new Date(d + "T00:00").toLocaleDateString("en-SG", { day: "numeric", month: "short" });
  const chart = h("svg", { viewBox: `0 0 ${W} ${H + 24}`, role: "img", "aria-label": "Findings per week" }, h("line", { class: "axis", x1: 0, x2: W, y1: H, y2: H }),
    s.weeks.flatMap(([d, n], i) => { const bh = n / max * (H - 24), x = i * cw + cw / 2 - 11; return [tipOn(h("rect", { class: "hit", x: i * cw, y: 0, width: cw, height: H, tabindex: 0, "aria-label": `Week of ${lab(d)}: ${n}` }), `Week of ${lab(d)}: ${n} finding${n === 1 ? "" : "s"}`),
      n ? h("path", { class: "bar", "pointer-events": "none", d: `M${x} ${H}V${H - bh + 4}q0-4 4-4h14q4 0 4 4V${H}z` }) : "", i % 2 ? "" : h("text", { x: i * cw + cw / 2, y: H + 18, "text-anchor": "middle" }, lab(d))].filter(Boolean); }));
  const bars = (rows, none) => rows.length ? h("div", { class: "bars" }, rows.flatMap(([k, n]) => { const i = h("i"); i.style.width = n / rows[0][1] * 100 + "%"; return [h("span", {}, k), h("span", { class: "t" }, i), h("span", {}, n)]; })) : h("p", { class: "muted" }, none);
  const stat = (n, t) => h("div", {}, h("b", {}, n), h("span", { class: "muted small" }, t)), vol = can("volunteer");
  fill(main, head("Dashboard", vol ? (s.scope === "all" ? "Everyone's work in this copy." : "Your own work.") : "Findings are hidden for viewers."), h("div", { class: "stack" },
    h("div", { class: "stats" }, vol && [stat(s.open, "Findings to finish"), stat(s.ready, "Ready to report"), stat(s.spf, "Sent to police form"), stat(s.removed, "Removed or offline"), stat(s.searches, "Searches, 30 days")], stat(s.registry, "Registry entries"), stat(s.sites_new, "Sites to review")),
    vol && h("div", { class: "cols" }, h("div", { class: "panel stack" }, h("h2", {}, "Findings per week"), s.total ? chart : h("div", { class: "empty" }, h("p", {}, "Findings you record will be charted here."), btn("Start searching", async () => go("search"), "primary"))),
      h("div", { class: "panel stack" }, h("h2", {}, "Scam types"), bars(s.types, "No findings yet."), h("h2", {}, "Platforms"), bars(s.channels, "No findings yet."))),
    h("div", { class: "cols" }, vol && h("div", { class: "panel stack" }, h("h2", {}, "Next to do"), s.todo.length ? table(["Finding", "Next step"], s.todo.map(c => h("tr", {}, h("td", {}, h("button", { type: "button", class: "link", onclick: () => go("case", c.id) }, `${c.ref} ${c.title}`)), h("td", {}, c.status === "ready" ? "Report it" : c.missing.length ? "Add " + c.missing.join(", ") : "Review and mark ready", c.followup && h("div", { class: "muted small" }, "Follow up " + c.followup))))) : h("p", { class: "muted" }, "Nothing waiting.")),
      h("div", { class: "panel stack" }, h("h2", {}, "Latest scam news"), s.news.length ? h("ul", { class: "plainlist" }, s.news.map(n => h("li", {}, ext(n.url, n.title), h("div", { class: "muted small" }, [n.site, when(n.date)].filter(Boolean).join(", "))))) : h("p", { class: "muted" }, "Run an automatic scan to fill this list.")))));
};

/* ── Findings ────────────────────────────────────────────────────────────── */
VIEW.cases = main => {
  const list = h("div", { class: "panel" }), q = h("input", { type: "search", placeholder: "Search every field", "aria-label": "Search findings" }), st = select("s", [["open", "Not reported yet"], ["", "All findings"], ...Object.entries(STATUS)], "open"), sel = new Set();
  st.setAttribute("aria-label", "Status"); const go2 = btn("Report selected", async () => { if (!sel.size) throw new Error("Tick at least one finding."); go("report", { ids: [...sel] }); });
  const load = async () => { const d = await api("cases", { q: q.value }); const rows = d.cases.filter(c => !st.value || (st.value === "open" ? ["new", "ready"].includes(c.status) : c.status === st.value)); sel.clear();
    fill(list, table(["", "Finding", "Platform", "Risk", "Status", "Still needed", "Owner", "Updated"], rows.map(c => h("tr", {}, h("td", {}, h("input", { type: "checkbox", "aria-label": "Select " + c.ref, onchange: e => e.target.checked ? sel.add(c.id) : sel.delete(c.id) })), h("td", { class: "wrap" }, h("button", { type: "button", class: "link", onclick: () => go("case", c.id) }, c.title), h("div", { class: "muted small" }, c.ref, c.link && ", " + c.link.replace(/^https?:\/\//, "").slice(0, 60).replaceAll(".", "[.]"))), h("td", {}, c.channel), h("td", {}, levelTag(c.level)), h("td", {}, STATUS[c.status], c.sent.length ? h("div", { class: "muted small" }, "Sent: " + c.sent.map(x => DEST[x]).join(", ")) : null), h("td", { class: "small" }, c.missing.join(", ") || "Complete"), h("td", {}, c.owner_name), h("td", { class: "nw" }, when(c.updated)))), q.value || st.value !== "open" ? "No findings match." : "Nothing waiting. Go to Search to start looking.")); };
  let t; q.oninput = () => { clearTimeout(t); t = setTimeout(act(load), 250); }; st.onchange = act(load);
  const share = () => { const d = dialog("Share with another team's copy", h("p", {}, "Creates one encrypted file with your findings, screenshots under 5 MB and the registry. Send the passphrase separately, not in the same chat."), h("form", { class: "stack", onsubmit: act(async ev => { const r = await api("bundle/export", data(ev.target)); save(r.name, bytes(r.b64), "application/octet-stream"); d.close(); }) }, field("Passphrase", h("input", { name: "passphrase", type: "password", required: true, minlength: 10, autocomplete: "new-password" }), "At least 10 characters"), h("div", { class: "row end" }, h("button", { class: "primary" }, "Create file")))); };
  const imp = async () => { const f = await pick(".ssb"); const d = dialog("Import shared findings", h("form", { class: "stack", onsubmit: act(async ev => { const r = await api("bundle/import", null, { raw: f, headers: { "X-Passphrase": encodeURIComponent(data(ev.target).passphrase) } }); d.close(); toast(`${r.added} new findings, ${r.updated} updated, ${r.registry} registry entries`); await load(); }) }, h("p", {}, f.name), field("Passphrase", h("input", { name: "passphrase", type: "password", required: true, autocomplete: "off" })), h("div", { class: "row end" }, h("button", { class: "primary" }, "Import")))); };
  fill(main, head("Findings", can("lead") ? "" : "You see the findings you recorded or were assigned.", can("lead") && [btn("Export CSV", async () => { const r = await api("cases/export"); save(r.name, r.csv); }), btn("Share", async () => share()), btn("Import shared", imp)], btn("Record a finding", async () => findForm(), "primary")), h("div", { class: "stack" }, h("div", { class: "row" }, h("div", { class: "grow" }, q), h("div", {}, st), go2), list)); act(load)();
};
const bytes = b64 => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
const DEST = { group: "group", spf: "police form", platform: "platform" };
VIEW.case = async (main, id) => {
  let d; try { d = await api("case/get", { id }); } catch (e) { toast(e.message, true); return go("cases"); }
  const c = d.case, a = c.assessment, again = () => go("case", id), note = h("textarea", { "aria-label": "New note", placeholder: "What else did you find out?" });
  const fetchFile = async e => { const r = await api("evidence/get", { id, file: e.file }); if (!r.intact) toast("Warning: this file no longer matches its fingerprint.", true); return new Blob([bytes(r.b64)], { type: PIC.test(e.name) ? "image/png" : "application/octet-stream" }); };
  const thumb = e => { const im = h("img", { alt: e.name, class: "thumb" }); fetchFile(e).then(b => { im.src = URL.createObjectURL(b); }).catch(() => { }); return h("button", { type: "button", class: "thumbbtn", "aria-label": "Enlarge " + e.name, onclick: () => dialog(e.name, h("img", { src: im.src, alt: e.name, class: "full" })) }, im); };
  const addAll = async fs => { for (const f of fs) await addFile(id, f); toast("Evidence added"); again(); };
  const drop = h("div", { class: "bin", tabindex: 0 }, "Paste (Ctrl+V) or drop screenshots and files here, or ", h("button", { type: "button", class: "link", onclick: act(async () => addAll([await pick("")])) }, "choose a file"));
  drop.addEventListener("dragover", e => e.preventDefault()); drop.addEventListener("drop", e => { e.preventDefault(); act(() => addAll([...e.dataTransfer.files]))(); });
  main.addEventListener("paste", e => { const f = [...e.clipboardData.files].map((x, i) => new File([x], x.name === "image.png" ? `screenshot-${stamp().replace(/\D/g, "")}-${i + 1}.png` : x.name, { type: x.type })); if (f.length) { e.preventDefault(); act(() => addAll(f))(); } });
  const ev = h("div", { class: "panel stack" }, h("div", { class: "row between" }, h("h2", {}, "Evidence"), c.link.startsWith("http") && btn("Capture web page", captureTo(c.link, id), "small")), drop, c.evidence.length ? h("div", { class: "evs" }, c.evidence.map(e => h("div", { class: "ev1" }, e.file && PIC.test(e.name) ? thumb(e) : h("div", { class: "thumb ph" }, (e.name.split(".").pop() || "file").toUpperCase()), h("div", {}, h("b", {}, e.name), h("div", { class: "muted small" }, `${when(e.at)}, ${e.by}, ${(e.size / 1024).toFixed(0)} KB`), h("div", { class: "mono muted" }, "SHA-256 " + e.sha256), h("div", { class: "row" }, e.file ? [btn("Save", async () => save(e.name, await fetchFile(e)), "small"), btn("Remove", async () => confirmDo("Remove this evidence?", e.name + " will be deleted from this finding. The removal is recorded in the history.", "Remove", async () => { await api("evidence/delete", { id, file: e.file }); again(); }), "small danger")] : h("span", { class: "muted small" }, "Fingerprint only, file not stored")))))) : null);
  fill(main, head(c.title, `${c.ref}, recorded ${when(c.created)}, owned by ${d.owner_name}`, btn("Evidence pack (ZIP)", async () => { const r = await api("report/pack", { ids: [id] }); save(r.name, bytes(r.b64), "application/zip"); }), can("admin") && btn("Delete", async () => confirmDo("Delete this finding?", `${c.ref} and its evidence will be removed for good.`, "Delete finding", async () => { await api("case/delete", { id }); go("cases"); }), "danger"), btn("Report this", async () => go("report", { ids: [id] }), "primary")),
    h("div", { class: "cols" }, h("div", { class: "stack" },
      d.missing.length ? h("div", { class: "notice" }, h("b", {}, "Still needed: "), d.missing.join(", ")) : null, ev,
      h("form", { class: "panel stack", onsubmit: act(async e => { await api("case/update", { id, ...data(e.target) }); toast("Finding saved"); again(); }) }, h("h2", {}, "Details"), field("Title", h("input", { name: "title", value: c.title, maxlength: 160, required: true })), field("Web address", h("input", { name: "link", value: c.link, spellcheck: "false" })),
        h("div", { class: "form2" }, field("Account, page or seller name", h("input", { name: "account", value: c.account })), field("Platform", chanSel(c.channel)), field("Suspected type", typeSel(c.type)), field("Date and time seen", h("input", { name: "seen", type: "datetime-local", value: c.seen })), field("Status", select("status", Object.entries(STATUS), c.status)), field("Check again on", h("input", { name: "followup", type: "date", value: c.followup })),
          can("lead") && field("Owner", select("owner", [...(d.people.some(p => p.id === c.owner) ? [] : [[c.owner, d.owner_name]]), ...d.people.map(p => [p.id, p.name])], c.owner))), field("What did you see?", h("textarea", { name: "summary", rows: 4, value: c.summary })), h("div", { class: "row end" }, h("button", { class: "primary" }, "Save changes"))),
      h("div", { class: "panel stack" }, h("h2", {}, "Notes"), c.notes.slice().reverse().map(n => h("div", {}, h("div", { class: "muted small" }, `${when(n.at)}, ${n.by}`), h("div", { class: "pre" }, n.text))), note, h("div", { class: "row end" }, btn("Add note", async () => { await api("case/note", { id, text: note.value }); again(); }))),
      h("details", { class: "panel" }, h("summary", {}, "History"), h("ul", { class: "plainlist" }, c.history.slice().reverse().map(x => h("li", {}, `${when(x.at)} ${x.by}: ${x.text}`))))),
      h("div", { class: "stack" }, h("div", { class: "verdict " + (a.level || "none") }, h("div", { class: "n" }, a.score || 0, h("small", {}, "/100")), h("div", {}, h("h2", {}, a.label || "Not assessed"), h("p", {}, (a.types || []).map(t => t.name).join(" / ")))),
        h("div", { class: "panel stack" }, h("h2", {}, "Reports sent"), c.reports.length ? h("ul", { class: "plainlist" }, c.reports.map(r => h("li", {}, `${when(r.at)}: ${DEST[r.to]}, by ${r.by}` + (r.ref ? `, reference ${r.ref}` : "")))) : h("p", { class: "muted" }, "Not reported yet.")),
        d.related.length ? h("div", { class: "panel" }, h("h2", {}, "Possibly the same scammer"), h("ul", { class: "plainlist" }, d.related.map(r => h("li", {}, h("button", { type: "button", class: "link", onclick: () => go("case", r.id) }, `${r.ref} ${r.title}`), h("span", { class: "muted small" }, " " + (r.why || "shares a number, site or account")))))) : null,
        a.indicators && Object.keys(a.indicators).length ? h("div", { class: "panel stack" }, h("h2", {}, "Numbers, sites and accounts"), kv(Object.fromEntries(Object.entries(a.indicators).map(([k, v]) => [KIND[k], v.join(", ")])))) : null,
        c.private && Object.keys(c.private).length ? h("div", { class: "panel stack" }, h("h2", {}, "Private details from version 4.0"), h("p", { class: "muted" }, "Shown here only. Never added to reports, evidence packs or shared files. Notes from 4.0 are left out of reports too."), kv(Object.fromEntries(Object.entries(c.private).map(([k, v]) => [{ person: "Person", contact: "Contact", loss: "Amount lost (S$)", report_no: "Police report", channel: "Channel" }[k], String(v)])))) : null,
        c.text ? h("div", { class: "panel stack" }, h("h2", {}, "Text as shown"), h("div", { class: "pre" }, c.text)) : null, a.findings?.length ? h("div", { class: "panel stack" }, h("h2", {}, "Warning signs"), signs(a.findings)) : null)));
};

/* ── Report ──────────────────────────────────────────────────────────────── */
/** A copy that fits the form: under 2 MB, and page captures carry their address, because the form wants the full URL visible. */
async function forForm(f, blob) {
  const src = /-page\.png$/.test(f.name) && (f.source || "").replace(/^Captured from /, "");
  if (!src && f.size < 1.95e6) return [f.name, blob];
  const im = await createImageBitmap(blob); let k = Math.min(1, 1600 / im.width, 9000 / im.height);
  for (let q = .88; ; q = Math.max(.5, q - .1), k *= .85) {
    const w = Math.max(320, Math.round(im.width * k)), ih = Math.round(im.height * w / im.width), c = h("canvas"), x = c.getContext("2d"), lines = [];
    if (src) { x.font = "16px Consolas, monospace"; let l = ""; for (const ch of src) { if (x.measureText(l + ch).width > w - 24) { lines.push(l); l = ""; } l += ch; } lines.push(l, `Captured ${when(f.at)} Singapore time. This strip was added by Scam Sniffer.`); }
    const top = lines.length ? lines.length * 22 + 16 : 0; c.width = w; c.height = ih + top; x.fillStyle = "#fff"; x.fillRect(0, 0, w, c.height); x.fillStyle = "#111"; x.font = "16px Consolas, monospace"; lines.forEach((l, i) => x.fillText(l, 12, 26 + i * 22)); x.drawImage(im, 0, top, w, ih);
    const b = await new Promise(r => c.toBlob(r, "image/jpeg", q)); if (b.size < 1.95e6 || k < .15) return [f.name.replace(/\.\w+$/, "") + "-for-form.jpg", b];
  }
}
const CSAM = "Child Sexual Abuse Material";
/** One card per finding, in the order of the Cyber Guardian Plus Reporting Form. */
function guardianForm(i, r, sent, build) {
  const a = i.answers, done = i.reports.some(x => x.to === "spf"), ref = h("input", { "aria-label": "Reference number" }), why = h("textarea", { rows: 12, "aria-label": a.why_label }); why.value = a.why;
  const nat = select("nature", r.natures.map(n => [n, n]), a.nature); nat.setAttribute("aria-label", "What are you reporting today?"); nat.onchange = act(async () => { await api("case/update", { id: i.id, nature: nat.value }); await build(); });
  const pics = i.files.filter(f => PIC.test(f.name)), bad = a.nature === CSAM;
  return h("div", { class: "stack gform" }, h("div", { class: "row between" }, h("h3", {}, `${i.ref} ${i.title}`), done ? tag("Done", "ok") : null),
    h("div", {}, h("b", {}, "What are you reporting today?"), nat),
    h("div", { class: "stack tight" }, h("b", {}, "Where did you encounter the content?"), a.where.length ? a.where.map(s => h("div", { class: "gplace" }, h("div", {}, h("b", {}, s.label), h("span", { class: "muted small" }, " " + s.hint)), s.values.map(v => h("div", { class: "row between nowrap" }, h("span", { class: "mono" }, v), btn("Copy", () => copy(v), "small"))))) : h("p", { class: "muted" }, "No link, account or number was recorded. Add it to the finding first.")),
    bad ? h("div", { class: "notice" }, "Do not capture, save or send this material. Give the address and describe it in words only. If the form insists on a screenshot, stop and ask your SPF contact how to report it.") :
      h("div", { class: "stack tight" }, h("b", {}, "Screenshots (up to 3, 2 MB each)"), h("span", { class: "muted small" }, "The full web address must be visible, plus the profile name on social media. Page captures get the address added on top. Larger pictures are made smaller. Your originals are not changed."), pics.length ? h("div", { class: "row" }, pics.slice(0, 12).map(f => btn(f.name, async () => { const x = await api("evidence/get", { id: i.id, file: f.file }); save(...await forForm(f, new Blob([bytes(x.b64)])), "application/octet-stream"); }, "small"))) : h("p", { class: "muted" }, "At least one screenshot is required. Paste it into the finding first.")),
    h("div", {}, h("div", { class: "row between" }, h("b", {}, a.why_label), btn("Copy", () => copy(why.value), "small")), h("div", { class: "muted small" }, "Read it through and correct it. Report only what you saw."), why),
    field("Response ID (shown after you submit, optional)", ref), h("div", { class: "row end" }, btn("I have submitted this one", sent([i.id], "spf", () => ref.value), "primary")));
}

VIEW.report = async (main, arg) => {
  let all; try { all = (await api("cases")).cases; } catch (e) { return toast(e.message, true); }
  const sel = new Set(arg?.ids || []), out = h("div", { class: "stack" }), open = all.filter(c => ["new", "ready"].includes(c.status) || sel.has(c.id));
  const sent = (ids, to, ref = "") => async () => { await api("report/sent", { ids, to, ref: typeof ref === "function" ? ref() : ref }); toast("Recorded"); await build(); };
  const build = async () => {
    if (!sel.size) return fill(out, h("div", { class: "panel empty" }, h("p", {}, "Tick one or more findings to prepare the reports.")));
    const ids = [...sel], r = await api("report/build", { ids }), was = to => r.items.every(i => i.reports.some(x => x.to === to)), done = to => was(to) ? tag("Done", "ok") : null;
    const miss = r.items.filter(i => i.missing.length), gt = h("textarea", { rows: 14, "aria-label": "Message to the group" }), ref = h("input", { "aria-label": "Reference number" }); gt.value = r.group;
    const files = r.items.flatMap(i => i.files.map(f => ({ ...f, id: i.id }))).filter(f => !/capture-record|page-source/.test(f.name));
    fill(out, miss.length ? h("div", { class: "notice" }, h("b", {}, "Stronger reports need: "), miss.map(i => `${i.ref}: ${i.missing.join(", ")}`).join("; ")) : null,
      h("div", { class: "cols" }, h("div", { class: "panel stack" }, h("div", { class: "row between" }, h("h2", {}, "1. " + r.form_name), done("spf")), h("p", { class: "muted" }, "Open the form, copy each answer across, attach the pictures and submit it yourself. This app never submits for you."), h("div", {}, h("a", { class: "btn", href: r.form_url, target: "_blank", rel: "noreferrer noopener" }, "Open the form")),
        ...(r.guardian ? [h("p", { class: "muted small" }, "Sign in with Singpass; it fills in your name and mobile number. Submit one form for each finding."), r.items.map(i => guardianForm(i, r, sent, build))] : [
        r.form.map(f => { const t = f.big ? h("textarea", { rows: 12 }) : h("textarea", { rows: Math.min(4, f.value.split("\n").length), class: "one" }); t.value = f.value; t.setAttribute("aria-label", f.label); return h("div", {}, h("div", { class: "row between" }, h("b", {}, f.label), btn("Copy", () => copy(t.value), "small")), f.hint && h("div", { class: "muted small" }, f.hint), t); }),
        files.length ? h("div", {}, h("b", {}, "Files to attach"), h("div", { class: "row" }, files.slice(0, 12).map(f => btn(f.name, async () => { const x = await api("evidence/get", { id: f.id, file: f.file }); save(x.name, bytes(x.b64), "application/octet-stream"); }, "small")))) : null,
        field("Reference number (if the form gives one)", ref), h("div", { class: "row end" }, btn("I have submitted the form", sent(ids, "spf", () => ref.value), "primary"))])),
        h("div", { class: "stack" }, h("div", { class: "panel stack" }, h("div", { class: "row between" }, h("h2", {}, "2. " + r.group_name), done("group")), h("p", { class: "muted" }, "Links are made unclickable so nobody opens them by accident."), gt, h("div", { class: "row end" }, btn("Copy", () => copy(gt.value)), waBtn(() => gt.value), r.group_url && h("a", { class: "btn", href: r.group_url, target: "_blank", rel: "noreferrer noopener" }, "Open group chat"), btn("I have posted it", sent(ids, "group"), "primary"))),
          h("div", { class: "panel stack" }, h("div", { class: "row between" }, h("h2", {}, "3. Ask the platform to remove it"), done("platform")), r.items.map(i => h("div", {}, h("b", {}, `${i.ref} ${i.title}`), i.platform.length ? h("ul", { class: "plainlist" }, i.platform.map(p => h("li", {}, p.url ? ext(p.url, p.name) : h("b", {}, p.name), ": " + p.how))) : h("p", { class: "muted" }, "Set the platform on the finding to see how."))), h("div", { class: "row end" }, btn("I have reported it", sent(ids, "platform")))),
          h("div", { class: "panel row between" }, h("div", {}, h("h2", {}, "Evidence pack"), h("span", { class: "muted" }, "Printable report, original files and fingerprints.")), btn("Download ZIP", async () => { const x = await api("report/pack", { ids }); save(x.name, bytes(x.b64), "application/zip"); })))));
  };
  const one = () => h("div", { class: "stack" }, h("div", { class: "panel" }, table(["", "Finding", "Platform", "Status", "Still needed"], open.map(c => h("tr", {}, h("td", {}, h("input", { type: "checkbox", checked: sel.has(c.id), "aria-label": "Select " + c.ref, onchange: act(async e => { e.target.checked ? sel.add(c.id) : sel.delete(c.id); await build(); }) })), h("td", { class: "wrap" }, h("button", { type: "button", class: "link", onclick: () => go("case", c.id) }, `${c.ref} ${c.title}`)), h("td", {}, c.channel), h("td", {}, STATUS[c.status], c.sent.length ? h("div", { class: "muted small" }, "Sent: " + c.sent.map(x => DEST[x]).join(", ")) : null), h("td", { class: "small" }, c.missing.join(", ") || "Complete"))), "No findings are waiting to be reported.")), out);
  const team = () => { const t = h("textarea", { rows: 18, "aria-label": "Activity summary" }), days = h("select", { "aria-label": "Period" }, [["1", "Today and yesterday"], ["7", "Last 7 days"], ["30", "Last 30 days"], ["90", "Last 90 days"]].map(([v, l]) => h("option", { value: v, selected: v === "7" }, l))); const load = act(async () => { t.value = (await api("report/summary", { days: days.value })).text; }); days.onchange = load; load(); return h("div", { class: "panel stack" }, h("div", { class: "row between" }, h("p", { class: "muted" }, can("lead") ? "Totals for everyone in this copy." : "Totals for your own work."), h("div", {}, days)), t, h("div", { class: "row end" }, btn("Copy", () => copy(t.value)), waBtn(() => t.value))); };
  fill(main, head("Report", "Prepare the police form and the message to your group. You check and send them."), tabs([["one", "Report findings", one], ["team", "Activity summary", team]])); act(build)();
};

/* ── Registry ────────────────────────────────────────────────────────────── */
function regForm(r = {}, done) {
  const d = dialog(r.id ? "Edit registry entry" : "Add to scam registry", h("form", { class: "stack", onsubmit: act(async ev => { await api("registry/save", { ...data(ev.target), ...(r.id ? { kind: r.kind, value: r.value } : {}) }); d.close(); toast("Registry updated"); done?.(); }) },
    r.id ? h("p", { class: "mono" }, r.value) : h("div", { class: "form2" }, field("Kind", select("kind", Object.entries(KIND), r.kind || "phone")), field("Value", h("input", { name: "value", value: r.value || "", required: true }))),
    h("div", { class: "form2" }, field("Status", select("status", Object.entries(REG).filter(([k]) => k !== "confirmed" || can("lead")), r.status || "suspected")), field("Scam type", typeSel(r.type))), field("Note", h("input", { name: "label", value: r.label || "", maxlength: 200, placeholder: "For example: fake DBS SMS, Dec 2026" })), h("div", { class: "row end" }, h("button", { class: "primary" }, "Save"))));
}
VIEW.registry = main => {
  const list = h("div", { class: "panel" }), q = h("input", { type: "search", placeholder: "Search a number, site, account or note", "aria-label": "Search registry" }), k = select("k", [["", "All kinds"], ...Object.entries(KIND)], ""); k.setAttribute("aria-label", "Kind");
  const load = async () => { const d = await api("registry", { q: q.value, kind: k.value }); fill(list, d.total > d.rows.length && h("p", { class: "muted small" }, `Showing the newest ${d.rows.length} of ${d.total}. Search to narrow it down.`), table(["Kind", "Value", "Status", "Type and note", "#Findings", ""], d.rows.map(r => h("tr", {}, h("td", { class: "nw" }, KIND[r.kind]), h("td", { class: "wrap mono" }, r.value), h("td", {}, levelTag({ confirmed: "high", suspected: "medium", cleared: "none" }[r.status], REG[r.status])), h("td", { class: "wrap" }, [C.types[r.type], r.label].filter(Boolean).join(": "), h("div", { class: "muted small" }, `${r.by}, ${when(r.updated)}`)), h("td", { class: "num" }, r.cases || ""), h("td", { class: "num" }, can("volunteer") && btn("Edit", async () => regForm(r, load), "small"), " ", can("lead") && btn("Delete", async () => confirmDo("Delete this entry?", r.value + " will no longer be flagged.", "Delete entry", async () => { await api("registry/delete", { id: r.id }); await load(); }), "small danger")))), q.value || k.value ? "No entries match. That does not mean it is safe." : "No entries yet. Add scam numbers, sites and accounts here and every later check will match against them.")); };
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
/* ── Forensic tools ──────────────────────────────────────────────────────── */
function tool(id, intro, ph, label, render, opt = {}) {
  return (first) => {
    const inp = opt.big ? h("textarea", { placeholder: ph, rows: 7, "aria-label": ph }) : h("input", { placeholder: ph, "aria-label": ph }), out = h("div", { class: "stack" });
    const run = act(async () => { fill(out, h("p", { class: "busy muted" }, opt.wait || "Checking…")); try { const r = await api(opt.api || "tool", { tool: id, value: inp.value, visit: true }); fill(out, render(r, inp.value)); } catch (e) { fill(out); throw e; } });
    if (first) { inp.value = first; setTimeout(run); }
    return h("div", { class: "panel stack" }, h("p", { class: "muted" }, intro), h("form", { class: "stack", onsubmit: run }, h("div", { class: opt.big ? "stack" : "row" }, h("div", { class: "grow" }, inp), h("div", {}, h("button", { class: "primary" }, label)))), out);
  };
}
const inReg = r => r ? h("div", { class: "notice" }, levelTag(r.status === "confirmed" ? "high" : "medium", "In registry: " + REG[r.status]), " ", r.label) : null;
const mini = r => h("div", { class: "verdict " + r.level }, h("div", { class: "n" }, r.score, h("small", {}, "/100")), h("div", { class: "grow" }, h("h2", {}, r.label), h("p", {}, r.official ? "This is an official site." : ADVICE[r.level])));
const textOut = r => { const t = h("textarea", { rows: 8, "aria-label": "Result" }); t.value = r.text; return [r.counts && h("p", {}, Object.keys(r.counts).length ? "Hidden: " + Object.entries(r.counts).map(([k, n]) => `${k} (${n})`).join(", ") : "No personal data patterns found. Names are not detected, so read it through."), t, h("div", { class: "row end" }, btn("Copy", () => copy(t.value)))]; };
const recBtn = p => can("volunteer") ? btn("Record as finding", async () => findForm(p), "primary") : null;
const list = xs => h("ul", { class: "plainlist mono" }, xs.map(x => h("li", {}, x)));
/** Error level analysis: re-save as JPEG and amplify the difference. */
async function ela(file) {
  const im = await createImageBitmap(file), k = Math.min(1, 1400 / Math.max(im.width, im.height)), w = Math.round(im.width * k), ht = Math.round(im.height * k), mk = () => { const c = h("canvas", { width: w, height: ht, class: "full" }); return [c, c.getContext("2d", { willReadFrequently: true })]; };
  const [a, ax] = mk(), [b, bx] = mk(); ax.fillStyle = "#fff"; ax.fillRect(0, 0, w, ht); ax.drawImage(im, 0, 0, w, ht);
  const again = await createImageBitmap(await new Promise(r => a.toBlob(r, "image/jpeg", .9))); bx.drawImage(again, 0, 0);
  const p = ax.getImageData(0, 0, w, ht), q = bx.getImageData(0, 0, w, ht); let top = 1; for (let i = 0; i < p.data.length; i++) if (i % 4 !== 3) { const d = Math.abs(p.data[i] - q.data[i]); q.data[i] = d; if (d > top) top = d; }
  const g = Math.min(25, 255 / top); for (let i = 0; i < q.data.length; i++) if (i % 4 !== 3) q.data[i] *= g; bx.putImageData(q, 0, 0); return b;
}
const REVERSE = [["Google Images", "https://images.google.com/"], ["TinEye", "https://tineye.com/"], ["Bing Visual Search", "https://www.bing.com/visualsearch"], ["Yandex Images", "https://yandex.com/images/"]];
function examineTool() {
  const out = h("div", { class: "stack" });
  const run = async f => {
    if (f.size > 60e6) throw new Error("Files up to 60 MB can be examined."); fill(out, h("p", { class: "busy muted" }, "Examining " + f.name));
    let r; try { r = await api("file?name=" + encodeURIComponent(f.name), null, { raw: f }); } catch (e) { fill(out); throw e; }
    const img = f.type.startsWith("image/"), dh = img ? await dhash(f).catch(() => "") : "", fi = r.file || { name: f.name, meta: {}, notes: [], permissions: [], contents: [], size: f.size, kind: "E-mail", sha256: "" };
    const seen = can("volunteer") && fi.sha256 ? (await api("forensic", { tool: "verify", value: fi.sha256, dhash: dh })).rows : [], gps = (fi.meta || {})["GPS position"], elaBox = h("div", { class: "stack" });
    fill(out, r.result.findings.length ? h("div", { class: "stack" }, mini(r.result), signs(r.result.findings)) : null, r.email ? emailBox(r.email) : fileBox(fi),
      fi.meta && h("div", { class: "stack tight" }, h("h2", {}, "Hidden details (metadata)"), Object.keys(fi.meta).length ? kv(fi.meta) : h("p", { class: "muted" }, "None found."), gps && ext("https://www.google.com/maps?q=" + encodeURIComponent(gps.replace(" ", "")), "Show the position on a map"), (fi.notes || []).map(n => h("div", { class: "notice" }, n))),
      seen.length ? h("div", {}, h("h2", {}, "Seen before in"), h("ul", { class: "plainlist" }, seen.map(s => h("li", {}, h("button", { type: "button", class: "link", onclick: () => go("case", s.id) }, s.ref), ` ${s.name}, ${when(s.at)} (${s.how === "exact" ? "identical file" : "looks alike"})`)))) : can("volunteer") && fi.sha256 ? h("p", { class: "muted" }, "This file is not in any finding you can see.") : null,
      img ? h("div", { class: "stack" }, h("h2", {}, "Has this picture been used elsewhere?"), h("p", { class: "muted" }, "Scammers reuse stolen photos. Open a service and upload the picture there yourself. Do not upload private pictures."), h("div", { class: "row" }, REVERSE.map(([n, u]) => h("a", { class: "btn", href: u, target: "_blank", rel: "noreferrer noopener" }, n))), h("h2", {}, "Editing check (error level analysis)"), h("p", { class: "muted" }, "Areas that are much brighter than similar areas around them may have been pasted in. Only useful on original JPEG photos, and never proof by itself."), h("div", {}, btn("Show the editing check", async () => { fill(elaBox, await ela(f)); })), elaBox) : null,
      h("div", { class: "row end" }, recBtn({ files: [f], text: r.text?.slice(0, 5000), assessment: r.result, channel: r.email ? "E-mail" : "" })));
  };
  const box = h("div", { class: "bin", tabindex: 0 }, "Paste (Ctrl+V) or drop a picture, PDF, Office, APK or e-mail file here, or ", h("button", { type: "button", class: "link", onclick: act(async () => run(await pick(""))) }, "choose a file"));
  const el = h("div", { class: "panel stack" }, h("p", { class: "muted" }, "Shows what a file really is, its fingerprint and hidden details such as camera, author, dates and location. The file is never opened or uploaded."), box, out);
  box.addEventListener("dragover", e => e.preventDefault()); box.addEventListener("drop", e => { e.preventDefault(); act(() => run(e.dataTransfer.files[0]))(); }); box.addEventListener("paste", e => { const f = e.clipboardData.files[0]; if (f) act(() => run(f))(); }); return el;
}
function compareTool() {
  const a = h("textarea", { rows: 6, "aria-label": "First text", placeholder: "First text" }), b = h("textarea", { rows: 6, "aria-label": "Second text", placeholder: "Second text, or leave empty to search your findings" }), out = h("div");
  return h("div", { class: "panel stack" }, h("p", { class: "muted" }, "Scam groups reuse the same script. Compare two texts, or find earlier findings with the same wording. Numbers and links are ignored."), h("div", { class: "cols" }, a, b), h("div", { class: "row end" }, btn("Compare", async () => {
    if (b.value.trim()) { const r = await api("forensic", { tool: "compare", value: a.value, other: b.value }); return fill(out, h("p", {}, h("b", {}, r.score + "% the same wording. "), r.score >= 60 ? "Very likely the same script." : r.score >= 30 ? "Partly the same." : "Different, or too short to tell.")); }
    const r = await api("forensic", { tool: "similar", value: a.value }); fill(out, table(["Finding", "#Same wording"], r.rows.map(x => h("tr", {}, h("td", {}, h("button", { type: "button", class: "link", onclick: () => go("case", x.id) }, `${x.ref} ${x.title}`)), h("td", { class: "num" }, x.score + "%"))), "No similar findings."));
  }, "primary")), out);
}
function batchTool() {
  const t = h("textarea", { rows: 7, placeholder: "One message or link per line", "aria-label": "Messages" }), out = h("div"); let rows = [];
  return h("div", { class: "panel stack" }, h("p", { class: "muted" }, "Check up to 500 messages at once, offline. Paste one per line, or load a CSV with a “text” column. Nothing is saved."), t, h("div", { class: "row end" }, btn("Load CSV", async () => { t.value = await (await pick(".csv,.txt")).text(); }), btn("Check all", async () => {
    rows = (await api("batch", { csv: t.value })).rows; const n = l => rows.filter(r => r.level === l).length;
    const csv = async () => save("batch-results.csv", "\ufeff" + [["row", "score", "result", "type", "reasons", "found", "text"], ...rows.map(r => [r.n, r.score, r.label, r.type, r.reasons, r.indicators, r.text])].map(r => r.map(x => { x = String(x); if (/^[=+\-@\t]/.test(x)) x = "'" + x; return '"' + x.replaceAll('"', '""') + '"'; }).join(",")).join("\r\n"));
    fill(out, h("div", { class: "row between" }, h("p", {}, `${rows.length} checked: ${n("high")} high risk, ${n("medium")} suspicious, ${n("low")} with some signs, ${n("none")} with no known signs.`), btn("Export CSV", csv)),
      table(["#Row", "Result", "Type", "Message", "Reasons"], rows.slice().sort((a, b) => b.score - a.score).map(r => h("tr", {}, h("td", { class: "num" }, r.n), h("td", {}, levelTag(r.level)), h("td", {}, r.type), h("td", { class: "wrap" }, r.text.slice(0, 180)), h("td", { class: "wrap small" }, r.reasons)))));
  }, "primary")), out);
}
function qrTool() {
  const out = h("div", { class: "stack" });
  return h("div", { class: "panel stack" }, h("p", { class: "muted" }, "Shows where a QR code leads without opening it."), h("div", {}, btn("Choose a picture", async () => {
    const f = await pick("image/*"), r = await toPng(f); if (!r.qr) { fill(out); throw new Error("No QR code found. Crop the picture closer to the code."); }
    const a = await api("analyse", { text: r.qr }); fill(out, h("div", { class: "notice mono" }, r.qr), mini(a.result), signs(a.result.findings), h("div", {}, recBtn({ files: [f], text: r.qr, link: a.result.links[0]?.url, assessment: a.result })));
  }, "primary")), out);
}
const SITE = "The site will see this PC's internet address.";
const TOOLS = {
  "Websites": [
    ["domain", "Investigate a site", tool("domain", "Age, owner records, certificate, phishing lists and the page itself. " + SITE, "example.com or a full link", "Investigate", (r, v) => [mini(r), inReg(r.registry), h("div", { class: "row" }, recBtn({ channel: "Website", link: r.visit?.final || v, type: r.types[0]?.key, assessment: r }), can("volunteer") && btn("Capture page", captureTo(/^https?:/.test(v) ? v : "https://" + r.host + "/")), r.dns?.a?.[0] && btn("Who hosts it?", async () => go("tools", { tool: "ip", value: r.dns.a[0] })), btn("Page identifiers", async () => go("tools", { tool: "page", value: v }))), r.findings.length ? signs(r.findings) : null, siteBox(r)], { wait: "Looking it up. This can take up to 45 seconds…" })],
    ["capture", "Capture a page", () => { const i = h("input", { placeholder: "https://…", "aria-label": "Web address" }); return h("div", { class: "panel stack" }, h("p", { class: "muted" }, "Preserves a page before it disappears: full picture, source, server reply, certificate and time, each with a SHA-256 fingerprint. Creates a finding."), can("volunteer") ? h("form", { class: "row", onsubmit: act(async () => { if (!i.value.trim()) throw new Error("Enter a web address."); await captureTo(i.value.trim())(); }) }, h("div", { class: "grow" }, i), h("button", { class: "primary" }, "Capture")) : h("p", {}, "Viewers cannot record evidence.")); }],
    ["page", "Page identifiers", tool("page", "Finds tracking codes, contact links, form targets and outside servers in a page. The same code on two sites suggests the same operator. " + SITE, "Full link", "Read page", r => [h("p", {}, h("b", {}, r.title || "No title"), h("div", { class: "mono" }, r.final)),
      h("h2", {}, "Tracking and chat codes"), r.ids.length ? table(["Kind", "Code", "Find other sites using it"], r.ids.map(x => h("tr", {}, h("td", {}, x.kind), h("td", { class: "mono" }, x.value), h("td", {}, ext("https://publicwww.com/websites/" + encodeURIComponent('"' + x.value + '"') + "/", "PublicWWW"), " ", ext("https://www.google.com/search?q=" + encodeURIComponent('"' + x.value + '"'), "Google"))))) : h("p", { class: "muted" }, "None found."), r.contacts.length ? [h("h2", {}, "Contact links"), list(r.contacts)] : null, r.forms.length ? [h("h2", {}, "Forms send data to"), list(r.forms)] : null, r.copied_from && h("div", { class: "notice" }, "The page was copied from: " + r.copied_from), r.hosts.length ? [h("h2", {}, "Outside servers used"), list(r.hosts)] : null,
      h("h2", {}, "Server reply"), kv(Object.fromEntries(r.headers)), h("p", { class: "mono muted" }, "Page SHA-256 " + r.sha256)], { api: "forensic", wait: "Reading the page…" })],
    ["trace", "Expand a short link", tool("trace", "Follows a shortened link to its real destination without opening it in your browser. " + SITE, "https://bit.ly/…", "Expand", r => [r.landed_on ? h("div", { class: "notice" }, "Leads to: ", h("b", { class: "mono" }, r.landed_on)) : h("div", { class: "notice" }, "Stays on the same site."), mini(r), siteBox(r)], { wait: "Following the link…" })],
    ["look", "Find lookalike sites", tool("lookalike", "Finds registered imitations of a genuine site, such as misspellings and added words. Newest first.", "dbs.com.sg", "Search", r => [h("p", {}, `${r.live.length} of ${r.checked} possible lookalikes exist. Some may be harmless or owned by the real company.`), table(["Site", "How it differs", "Registered", "Phishing list", ""], r.live.map(x => h("tr", {}, h("td", { class: "wrap mono" }, x.domain), h("td", {}, x.why), h("td", { class: "nw" }, x.registered === undefined ? "Not checked" : x.registered || "Unknown"), h("td", {}, x.feeds.length ? levelTag("high", "Listed") : "No"), h("td", {}, btn("Investigate", async () => go("tools", { tool: "domain", value: x.domain }), "small")))), "None of the variations exist.")], { wait: "Testing about 260 variations. This can take a minute…" })],
    ["ip", "Who hosts it (IP)", tool("ip", "Shows the network owner and where to send an abuse report.", "IP address or site name", "Look up", r => kv({ "IP address": r.ip, Network: r.network, Owner: r.owner, Range: r.range, Country: r.country, "Server name": r.reverse, "Report abuse to": r.abuse_email }), { api: "forensic" })],
    ["archive", "Web archive", tool("archive", "Looks for older copies of a page in the Internet Archive.", "Site or full link", "Look up", (r, v) => [r.snapshot ? h("p", {}, "Closest copy: ", ext(r.snapshot.url, r.snapshot.date)) : h("p", {}, "No archived copy was found."), h("div", { class: "row" }, ext("https://web.archive.org/web/*/" + v, "All copies"), ext("https://archive.ph/" + v, "archive.today")), h("p", { class: "muted small" }, "Saving a page to a public archive makes it visible to everyone. Do not archive pages that show a victim's details.")], { api: "forensic" })]],
  "Accounts and numbers": [
    ["telegram", "Telegram channel", tool("telegram", "Reads a channel's public web preview without joining it or using your account.", "@channel or t.me link", "Read", r => [mini(r.result), inReg(r.registry), kv({ Name: r.name, Kind: r.kind, Title: r.title, About: r.about, ...Object.fromEntries(Object.entries(r.counters).map(([k, v]) => [k[0].toUpperCase() + k.slice(1), v])) }), h("div", {}, recBtn({ channel: "Telegram", link: r.url, account: r.name, type: r.result.types[0]?.key, text: [r.title, r.about, ...r.posts.slice(0, 5).map(p => p.text)].filter(Boolean).join("\n\n"), assessment: r.result })), r.result.findings.length ? signs(r.result.findings) : null, r.posts.length ? h("details", {}, h("summary", {}, `Latest public posts (${r.posts.length})`), r.posts.map(p => h("div", { class: "post" }, h("div", { class: "muted small" }, p.at, " UTC ", p.url), h("div", { class: "pre" }, p.text || "(picture or video only)")))) : h("p", { class: "muted" }, "No public posts are shown.")], { api: "forensic" })],
    ["phone", "Phone number", tool("phone", "Shows the country, type of line and what to watch for.", "+65 9123 4567", "Check", r => [inReg(r.registry), kv({ Number: r.number, Country: r.country || "Unknown", Type: r.kind }), h("ul", { class: "plainlist" }, r.notes.map(n => h("li", {}, n))), h("div", { class: "row" }, ext("https://www.google.com/search?q=" + encodeURIComponent(`"${r.number}" OR "${r.number.replace(/^\+65/, "")}"`), "Search the web for it"))])],
    ["wallet", "Crypto wallet", tool("wallet", "Checks that an address is real and links to its public transaction history.", "Wallet address", "Check", r => [inReg(r.registry), kv({ Network: r.network || "Not recognised", "Valid address": r.valid ? "Yes" : "No", Note: r.note }), r.valid && h("div", { class: "row" }, ext(r.explorer, "Open transaction history"), ext("https://www.chainabuse.com/address/" + encodeURIComponent(r.address), "Reports on Chainabuse"))])]],
  "Pictures and files": [["file", "Examine a picture or file", examineTool], ["qr", "Read a QR code", qrTool]],
  "Text": [["compare", "Compare wording", compareTool], ["decode", "Decode text or links", tool("decode", "Unwraps Facebook, Google and Outlook links, and decodes Base64, hex, URL and HTML encoding and Unix timestamps, layer by layer.", "Paste encoded text or a wrapped link", "Decode", r => [r.steps.length ? h("ol", { class: "steps" }, r.steps.map(s => h("li", {}, h("b", {}, s.how), h("div", { class: "mono" }, s.text)))) : h("p", {}, "No known encoding was found."), r.steps.length ? h("div", { class: "row end" }, btn("Copy result", () => copy(r.text))) : null], { api: "forensic", big: true })], ["batch", "Check many at once", batchTool],
    ["redact", "Hide personal data", tool("redact", "Masks NRIC, card numbers, OTPs, phones, e-mails and addresses before you share a message.", "Paste text", "Hide", textOut, { big: true })], ["defang", "Make links safe", tool("defang", "Rewrites links as hxxp and [.] so nobody can click them by accident.", "Paste text", "Convert", textOut, { big: true })]]
};
VIEW.tools = (main, arg) => {
  const body = h("div"), nav = h("div", { class: "toolnav" }, Object.entries(TOOLS).map(([g, ts]) => h("div", {}, h("h3", {}, g), ts.map(([k, n]) => h("button", { type: "button", "data-k": k, onclick: () => open(k) }, n)))));
  const open = (k, v) => { nav.querySelectorAll("button").forEach(b => b.setAttribute("aria-current", b.dataset.k === k ? "page" : "false")); const t = Object.values(TOOLS).flat().find(x => x[0] === k); fill(body, t[2](v)); };
  fill(main, head("Forensic tools", "Examine a site, account, picture or file without touching the scammer."), h("div", { class: "toolwrap" }, nav, body)); open(arg?.tool || "domain", arg?.value);
};

/* ── Help a victim ───────────────────────────────────────────────────────── */
VIEW.guide = main => {
  const steps = h("div"), show = k => { const p = C.playbooks.find(x => x.key === k); fill(steps, h("div", { class: "panel stack" }, h("h2", {}, p.name), h("ol", { class: "steps" }, p.steps.map(s => h("li", {}, s))), h("div", {}, btn("Copy steps", () => copy(p.name + "\n" + p.steps.map((s, i) => `${i + 1}. ${s}`).join("\n")))))); };
  const sel = h("select", { "aria-label": "What happened", onchange: () => show(sel.value) }, C.playbooks.map(p => h("option", { value: p.key }, p.name))); show("money");
  const nums = g => table(["", "", ""], C.hotlines.filter(x => g.includes(x.group)).map(x => h("tr", {}, h("td", {}, x.name), h("td", { class: "phone" }, x.number), h("td", { class: "small muted" }, x.note))));
  fill(main, head("Handy info", "Not part of your patrol, but useful when someone asks you for help."), h("div", { class: "cols" }, h("div", { class: "stack" }, h("div", { class: "panel stack" }, h("h2", {}, "If someone tells you they were scammed"), h("ol", { class: "steps" }, C.first.map(s => h("li", {}, s))), field("What happened?", sel)), steps),
    h("div", { class: "stack" }, h("div", { class: "panel stack" }, h("h2", {}, "Who to call"), nums(["main"]), h("h2", {}, "Bank fraud hotlines"), nums(["bank"]), nums(["other"]), h("p", { class: "muted small" }, `Bank numbers checked against scamshield.gov.sg on ${C.checked}. Check the official list if one does not work.`)), h("div", { class: "panel stack" }, h("h2", {}, "Official sites"), h("ul", { class: "plainlist" }, C.links.map(l => h("li", {}, h("a", { href: l.url, target: "_blank", rel: "noreferrer noopener" }, l.name))))))),
    h("div", { class: "stack know" }, h("h2", {}, "Know the scams"), h("div", { class: "panel stack" }, Object.entries(C.tips).map(([k, t]) => h("details", {}, h("summary", {}, C.types[k]), h("p", {}, t.what), h("ul", { class: "plainlist" }, t.do.map(x => h("li", {}, x))))))));
};

/* ── Accounts ────────────────────────────────────────────────────────────── */
const roleHelp = { viewer: "Can search, check and use the tools. Cannot see findings.", volunteer: "Also patrols, records findings and reports. Sees own or assigned findings.", lead: "Also sees and assigns all findings, confirms registry entries, exports and shares.", admin: "Also manages accounts, settings, backups and the activity log." };
function showTemp(name, pw) { dialog("Temporary password", h("p", {}, `Give this to ${name} in person or by phone. They must choose their own password at first sign-in. It is shown once.`), h("div", { class: "code" }, pw), h("div", { class: "row end" }, btn("Copy", () => copy(pw)))); }
VIEW.users = main => {
  const people = () => { const box = h("div", { class: "stack" }); const load = async () => { const d = await api("users"); fill(box, h("div", { class: "row end" }, btn("Add volunteer", async () => edit(null, load), "primary")), h("div", { class: "panel" }, table(["Name", "Username", "Role", "Status", "Last sign-in", ""], d.users.map(u => h("tr", {}, h("td", {}, u.display), h("td", { class: "mono" }, u.username), h("td", {}, ROLE[u.role]), h("td", {}, !u.active ? tag("Disabled") : u.locked ? levelTag("medium", "Locked") : u.online ? tag("Signed in", "ok") : u.must_change ? tag("Awaiting first sign-in") : tag("Active")), h("td", { class: "nw" }, when(u.last_login) || "Never"), h("td", { class: "nw" }, btn("Edit", async () => edit(u, load), "small"), " ", u.id !== me.id && btn("Reset password", async () => confirmDo("Reset password?", `${u.display} will be signed out and get a temporary password. This also unlocks the account.`, "Reset password", async () => { const r = await api("users/reset", { id: u.id }); await load(); showTemp(u.display, r.password); }), "small"), " ", u.id !== me.id && btn("Delete", async () => confirmDo("Delete this account?", `${u.display} will no longer be able to sign in. Their findings are kept. Disabling is usually better.`, "Delete account", async () => { await api("users/delete", { id: u.id }); await load(); }), "small danger")))))),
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
    h("form", { class: "panel stack", onsubmit: act(async ev => { await api("settings/save", data(ev.target)); toast("Reporting links saved"); reload(); }) }, h("h2", {}, "Where volunteers report"), h("p", { class: "muted" }, "Set to the Cyber Guardian Plus form. If SPF gives your team a different form, put its link here."), field("Police form name", h("input", { name: "form_name", value: s.form_name, maxlength: 80 })), field("Police form link", h("input", { name: "form_url", value: s.form_url, type: "url" })), field("Volunteer group name", h("input", { name: "group_name", value: s.group_name, maxlength: 80 })), field("Group chat link (optional)", h("input", { name: "group_url", value: s.group_url, type: "url", placeholder: "https://chat.whatsapp.com/… or https://t.me/…" })), h("div", { class: "row end" }, h("button", { class: "primary" }, "Save"))),
    h("div", { class: "panel stack" }, h("h2", {}, "Automatic scan"), h("p", { class: "muted" }, "Runs while the app is open and someone is signed in."), field("How often", mon), h("details", {}, h("summary", {}, "Sources and keywords"), picker), h("div", { class: "row end" }, btn("Save", async () => { await api("settings/save", { monitor: mon.value, ...picker.read() }); toast("Saved"); }, "primary")))),
    h("div", { class: "stack" }, h("div", { class: "panel stack" }, h("div", { class: "row between" }, h("h2", {}, "Phishing lists"), btn("Update now", async () => { const r = await api("feeds/update"); fill(fbox, feeds(r.feeds)); toast("Lists updated"); }, "small")), h("p", { class: "muted" }, "Downloaded when you sign in if older than 12 hours. Links are matched on this PC."), fbox),
      h("form", { class: "panel stack", onsubmit: act(async ev => { const f = data(ev.target); await api("settings/save", { keys: Object.fromEntries(Object.entries(f).filter(([, v]) => v)) }); toast("Keys saved, encrypted"); reload(); }) }, h("h2", {}, "Extra look-up services (optional)"), h("p", { class: "muted" }, "Everything works without these. Each needs your own free key, and receives the site name or link being checked."), Object.entries(KEYS).map(([k, [n, u]]) => field(n, h("input", { name: k, type: "password", autocomplete: "off", placeholder: s.keys[k] ? "Saved. Type to replace." : "Not set" }), h("span", {}, h("a", { href: u, target: "_blank", rel: "noreferrer noopener" }, "Get a key")))), h("div", { class: "row end" }, Object.values(s.keys).some(Boolean) && btn("Remove all keys", async () => { await api("settings/save", { keys: { virustotal: "", safebrowsing: "", urlhaus: "" } }); reload(); }, "danger"), h("button", { class: "primary" }, "Save keys"))),
      h("div", { class: "panel stack" }, h("div", { class: "row between" }, h("h2", {}, "Backup"), btn("Back up now", async () => { const r = await api("backup"); toast("Backup saved: " + r.path); reload(); }, "small")), h("p", { class: "muted" }, "One automatic copy a day, last 7 kept. Copies stay encrypted. To restore: exit the program, then replace scamsniffer.db in the data folder with a copy renamed to that name. If scamsniffer.db-wal or scamsniffer.db-shm are there, move them away too."), h("div", { class: "mono" }, s.folder + "\\backups"), s.backups.length ? h("ul", { class: "plainlist mono" }, s.backups.map(b => h("li", {}, b))) : null),
      h("form", { class: "panel stack", onsubmit: act(async ev => { const r = await api("recovery/new", data(ev.target)); dialog("New recovery code", h("p", {}, "The old code no longer works. Write this down and keep it away from this PC."), h("div", { class: "code" }, r.code)); ev.target.reset(); }) }, h("h2", {}, "Recovery code"), field("Your password", h("input", { name: "current", type: "password", required: true, autocomplete: "current-password" })), h("div", { class: "row end" }, h("button", {}, "Make a new code"))))));
};

document.documentElement.dataset.theme = localStorage.theme || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
boot().catch(e => fill($("#app"), h("div", { class: "gate" }, h("div", { class: "panel" }, h("h1", {}, "Could not start"), h("p", {}, e.message)))));
