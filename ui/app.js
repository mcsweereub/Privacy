"use strict";
// Privacy's page. The session token arrives in the URL fragment (#token=...), which is never sent to a server.

const token = new URLSearchParams(location.hash.slice(1)).get("token") || sessionStorage.getItem("privacy-token") || "";
if (token) { sessionStorage.setItem("privacy-token", token); history.replaceState(null, "", location.pathname); }

const $ = (sel, el = document) => el.querySelector(sel);
let tab = "files";
let timer = null;

async function api(path, opts = {}) {
  const res = await fetch(path, {
    ...opts,
    headers: { "X-Hub-Token": token, ...(opts.json !== undefined ? { "Content-Type": "application/json" } : {}), ...(opts.headers || {}) },
    body: opts.json !== undefined ? JSON.stringify(opts.json) : opts.body,
  });
  const type = res.headers.get("content-type") || "";
  const data = type.includes("json") ? await res.json() : await res.text();
  if (!res.ok) {
    const d = data && data.detail;
    throw new Error(typeof d === "string" ? d : Array.isArray(d) ? d.map(x => x.msg).join("; ") : (data.error && data.error.code) || `Error ${res.status}`);
  }
  return data;
}
const post = (path, json) => api(path, { method: "POST", json });

function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid instanceof Node ? kid : String(kid));
  return el;
}

function toast(msg, err = false) {
  const t = $("#toast");
  t.textContent = msg; t.className = err ? "err" : ""; t.hidden = false;
  clearTimeout(toast.t); toast.t = setTimeout(() => (t.hidden = true), err ? 7000 : 3500);
}

function btn(label, fn, cls = "") {
  return h("button", { class: "btn " + cls, onclick: async (e) => {
    const b = e.currentTarget; b.disabled = true;
    try { await fn(); } catch (err) { toast(err.message, true); } finally { b.disabled = false; }
  } }, label);
}

function ago(iso) {
  if (!iso) return "never";
  const s = (Date.now() - new Date(iso)) / 1000;
  if (s < 90) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} days ago`;
}
const size = (n) => n == null ? "" : n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(0)} KB` : `${(n / 1048576).toFixed(1)} MB`;

document.querySelectorAll("#tabs button").forEach(b => b.addEventListener("click", () => show(b.dataset.tab)));

function show(name) {
  tab = name;
  document.querySelectorAll("#tabs button").forEach(b => b.classList.toggle("on", b.dataset.tab === name));
  render();
}

const VIEWS = { files: () => filesView(), metadata: () => metadataView(), permissions: () => permissionsView(),
  breach: () => breachView(), settings: () => settingsView() };

async function render() {
  clearTimeout(timer);
  const wanted = tab;
  try {
    const view = await VIEWS[wanted]();
    if (tab === wanted) $("#main").replaceChildren(view);
  } catch (err) {
    $("#main").replaceChildren(h("p", { class: "empty" }, err.message === "bad_token"
      ? "This page needs to be opened from MyHub (or the link the server printed)." : `Couldn't load: ${err.message}`));
  }
}

function busyLine(busy) {
  const parts = Object.values(busy || {});
  $("#busy").textContent = parts.length ? "⟳ " + parts.join(" · ") : "";
  if (parts.length && (tab === "files" || tab === "permissions")) { clearTimeout(timer); timer = setTimeout(render, 3000); }
}

// -- personal files -----------------------------------------------------------------------------------

let showClosed = false;
async function filesView() {
  const [d, o] = await Promise.all([api(`/api/files?closed=${showClosed}`), api("/api/overview")]);
  busyLine(o.busy);
  const last = d.last;
  const list = d.files.filter(f => showClosed || f.status === "open");
  return h("div", {},
    h("div", { class: "row" },
      h("div", { class: "muted" }, last ? `Searched ${last.files_read} files ${ago(last.checked_at)} in ${d.folders.join(", ")}.` : `Not searched yet. Folders: ${d.folders.join(", ")}.`),
      h("span", { class: "spacer" }),
      d.busy ? h("span", { class: "muted" }, d.busy) : btn("Search now", async () => { await post("/api/run/scan"); toast("Searching your folders…"); render(); }, "primary"),
      h("label", { class: "check" }, h("input", { type: "checkbox", checked: showClosed, onchange: (e) => { showClosed = e.target.checked; render(); } }), "Show dealt-with")),
    h("p", { class: "muted small" }, "Looks inside documents, spreadsheets, PDFs and text files for National Insurance numbers, card numbers, bank details, passwords and keys, and for files named like passports or payslips. Everything is read on this PC; only masked hints are kept."),
    list.length ? h("div", { class: "list" }, list.map(fileItem)) : h("p", { class: "empty" }, last ? "Nothing found." : "Press Search now to look."));
}

function fileItem(f) {
  const risky = f.places.length > 0;
  const level = risky || f.score >= 5 ? "danger" : f.score >= 3 ? "caution" : "info";
  const actions = f.status === "open" ? [
    btn("Show in folder", () => post(`/api/files/${f.id}/reveal`)),
    btn("Move to private folder", async () => {
      const r = await post(`/api/files/${f.id}/private`);
      toast(`Moved to ${r.path}.`);
      render();
    }),
    btn("Delete", async () => { if (!confirm(`Move "${f.name}" to the Recycle Bin?`)) return; await post(`/api/files/${f.id}/recycle`); toast("Moved to the Recycle Bin."); render(); }, "danger"),
    btn("It's fine", async () => { await post(`/api/files/${f.id}/ignore`); render(); }),
  ] : f.status === "ignored" ? [btn("Show again", async () => { await post(`/api/files/${f.id}/reopen`); render(); })] : [];
  const statusText = { moved: "Moved to private folder", deleted: "Deleted", ignored: "Marked as fine", gone: "No longer there" }[f.status];
  return h("div", { class: "item", style: f.status !== "open" ? "opacity:.6" : null },
    h("div", { class: "head" }, h("span", { class: "dot " + level }), h("span", { class: "name" }, f.name),
      f.kinds.map(k => h("span", { class: "tag" }, k)), statusText ? h("span", { class: "tag" }, statusText) : null,
      h("span", { class: "spacer" }), h("span", { class: "muted small" }, size(f.size))),
    h("div", { class: "meta" }, f.path),
    f.places.length ? h("ul", {}, f.places.map(p => h("li", { class: "danger" }, `It's ${p}.`))) : null,
    h("div", { class: "meta" }, f.samples.join(" · ")),
    actions.length ? h("div", { class: "actions" }, actions) : null);
}

// -- metadata ------------------------------------------------------------------------------------------

async function metadataView() {
  const out = h("div", {});
  const input = h("input", { type: "file", accept: ".jpg,.jpeg,.png,.webp,.tif,.tiff,.pdf,.docx,.xlsx,.pptx,.docm,.xlsm,.pptm",
    onchange: () => input.files[0] && inspectFile(input.files[0], out) });
  const drop = h("div", { class: "card", style: "text-align:center;padding:30px;border-style:dashed;cursor:pointer",
    onclick: () => input.click(),
    ondragover: (e) => { e.preventDefault(); drop.style.borderColor = "var(--accent)"; },
    ondragleave: () => { drop.style.borderColor = ""; },
    ondrop: (e) => { e.preventDefault(); drop.style.borderColor = ""; if (e.dataTransfer.files[0]) inspectFile(e.dataTransfer.files[0], out); } },
    h("div", { class: "big", style: "font-weight:600" }, "Drop a photo, PDF or Office file here"), h("div", { class: "muted" }, "or click to choose one"));
  return h("div", {},
    h("p", { class: "muted small" }, "Photos can carry the GPS location they were taken at, your camera's serial number and your name; documents carry the author, company and editing history. See what's hidden in a file, then save a clean copy (your original isn't changed). Files are handled on this PC only."),
    drop, input, out);
}

async function inspectFile(file, out) {
  out.replaceChildren(h("p", { class: "muted" }, `Reading ${file.name}…`));
  try {
    const info = await api(`/api/metadata/inspect?name=${encodeURIComponent(file.name)}`, { method: "POST", body: file });
    const fields = info.fields;
    out.replaceChildren(h("div", { class: "item", style: "margin-top:14px" },
      h("div", { class: "head" }, h("span", { class: "name" }, file.name), h("span", { class: "spacer" }), h("span", { class: "muted small" }, size(file.size))),
      fields.length ? h("div", {},
        info.sensitive.length ? h("p", { class: "danger", style: "color:var(--bad)" }, `Personal details found: ${info.sensitive.join(", ")}.`) : h("p", { class: "muted" }, `${fields.length} hidden detail(s), nothing obviously personal.`),
        h("table", { class: "small", style: "border-collapse:collapse;width:100%" }, fields.map(f => h("tr", {},
          h("td", { style: "padding:3px 12px 3px 0;vertical-align:top;white-space:nowrap" + (f.sensitive === "yes" ? ";color:var(--bad)" : "") }, f.name),
          h("td", { class: "mono", style: "padding:3px 0;word-break:break-all" }, f.value))))) : h("p", { class: "muted" }, "No hidden details found."),
      h("div", { class: "actions" }, btn("Save a clean copy", async () => {
        const r = await api(`/api/metadata/clean?name=${encodeURIComponent(file.name)}`, { method: "POST", body: file });
        out.append(h("div", { class: "card", style: "margin-top:10px" },
          h("div", { class: "title" }, h("span", { class: "dot ok" }), `Saved ${r.path.split("\\").pop()} in Downloads`),
          h("div", { class: "detail" }, r.removed.length ? `Removed: ${r.removed.map(x => x.name).join(", ")}.` : "There was nothing to remove."),
          r.kept.length ? h("div", { class: "detail small" }, `Still there (needed by the file format): ${r.kept.map(x => x.name).join(", ")}.`) : null,
          h("div", { class: "row", style: "margin-top:8px" }, btn("Show in folder", () => post("/api/metadata/reveal", { path: r.path })))));
      }, "primary"))));
  } catch (err) {
    out.replaceChildren(h("p", { class: "empty" }, err.message));
  }
}

// -- permissions ---------------------------------------------------------------------------------------

async function permissionsView() {
  const r = await api("/api/permissions");
  const open = (uri) => btn("Settings…", () => post("/api/open", { uri }));
  return h("div", {},
    h("div", { class: "row" },
      h("div", { class: "muted" }, `Checked ${ago(r.checked_at)}. Checked daily; you're told if an app gets new access or a setting switches back on.`),
      h("span", { class: "spacer" }), btn("Check now", async () => { await api("/api/permissions?refresh=true"); render(); })),
    h("h2", {}, "Apps with access"),
    h("div", { class: "cards" }, r.capabilities.map(c => h("div", { class: "card" },
      h("div", { class: "title" }, h("span", { class: "dot " + (!c.on ? "ok" : c.in_use.length ? "danger" : c.allowed.length ? "warn" : "ok") }), c.title,
        h("span", { class: "spacer" }), c.link ? open(c.link) : null),
      !c.on ? h("div", { class: "detail" }, "Off for all apps.") :
        h("div", {},
          c.in_use.length ? h("div", { class: "detail", style: "color:var(--bad)" }, `In use now by ${c.in_use.join(", ")}`) : null,
          c.allowed.length ? h("ul", { class: "small", style: "margin:6px 0 0 16px;padding:0" }, c.allowed.slice(0, 8).map(a =>
            h("li", { title: a.path || a.id }, a.name, h("span", { class: "muted" }, a.last_used ? ` · used ${ago(a.last_used)}` : " · never used")))) : h("div", { class: "detail" }, "No apps allowed."),
          c.allowed.length > 8 ? h("div", { class: "detail small" }, `and ${c.allowed.length - 8} more`) : null)))),
    h("h2", {}, `Windows privacy settings (${r.sharing} sharing)`),
    h("div", { class: "list" }, r.settings.map(s => h("div", { class: "item" },
      h("div", { class: "head" }, h("span", { class: "dot " + (s.sharing ? "warn" : "ok") }), h("span", { class: "name" }, s.title),
        h("span", { class: "tag" }, s.sharing ? "on" : "off"), h("span", { class: "spacer" }),
        s.sharing && s.fixable ? btn("Turn off", async () => { await post(`/api/permissions/fix/${s.key}`); toast(s.note || "Turned off."); render(); }, "primary") : null,
        s.link ? open(s.link) : null),
      h("div", { class: "meta" }, s.explain)))));
}

// -- breach check --------------------------------------------------------------------------------------

async function sha1(text) {
  const buf = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

async function breachView() {
  const s = await api("/api/settings");
  const pw = h("input", { type: "password", placeholder: "Type a password to check", autocomplete: "off" });
  const pwOut = h("div", {});
  const email = h("input", { type: "text", placeholder: "you@example.com", autocomplete: "off" });
  const emailOut = h("div", {});
  const checkPw = async () => {
    if (!pw.value) return;
    const hash = await sha1(pw.value);
    pw.value = "";
    const text = await api(`/api/breach/range/${hash.slice(0, 5)}`);
    let count = 0;
    for (const line of text.split("\n")) {
      const [suffix, n] = line.trim().split(":");
      if (suffix === hash.slice(5)) { count = Number(n); break; }
    }
    pwOut.replaceChildren(h("div", { class: "card", style: "margin-top:10px" },
      h("div", { class: "title" }, h("span", { class: "dot " + (count ? "bad" : "ok") }),
        count ? `Found in breaches ${count.toLocaleString()} time(s)` : "Not found in any known breach"),
      h("div", { class: "detail" }, count ? "Criminals try these passwords first. Change it everywhere you use it, ideally to one from a password manager."
        : "That's good, but it doesn't prove it's strong: use a long, unique password for each site.")));
  };
  return h("div", {},
    h("h2", {}, "Has a password been leaked?"),
    h("p", { class: "muted small" }, "Your password never leaves this page. It is turned into a SHA-1 fingerprint here, and only the first 5 of its 40 characters go to Have I Been Pwned, which sends back hundreds of matching fingerprints to compare here."),
    h("div", { class: "row" }, pw, btn("Check", checkPw, "primary")), pwOut,
    h("h2", {}, "Has an email address been in a breach?"),
    s.hibp_key_set ? h("div", {},
      h("p", { class: "muted small" }, "This sends the email address to Have I Been Pwned with your API key."),
      h("div", { class: "row" }, email, btn("Check", async () => {
        const r = await post("/api/breach/email", { email: email.value });
        emailOut.replaceChildren(r.breaches.length ? h("div", { class: "list", style: "margin-top:10px" }, r.breaches.map(b => h("div", { class: "item" },
          h("div", { class: "head" }, h("span", { class: "dot bad" }), h("span", { class: "name" }, b.name), h("span", { class: "spacer" }), h("span", { class: "muted small" }, b.date)),
          h("div", { class: "meta" }, `Leaked: ${b.data.join(", ")}`)))) : h("p", { class: "muted" }, "Not found in any known breach."));
      }, "primary")), emailOut)
      : h("p", { class: "muted" }, "Checking an email here needs a Have I Been Pwned API key (paid; add it in Settings). You can also check for free at haveibeenpwned.com in your browser."));
}

// -- settings ------------------------------------------------------------------------------------------

async function settingsView() {
  const s = await api("/api/settings");
  const folders = h("textarea", {}, s.scan_folders.join("\n"));
  const priv = h("input", { type: "text", value: s.private_folder });
  const every = h("input", { type: "number", min: 0, max: 90, value: s.scan_every_days });
  const permEvery = h("input", { type: "number", min: 0, max: 30, value: s.permissions_every_days });
  const key = h("input", { type: "password", placeholder: s.hibp_key_set ? "A key is saved (leave blank to keep it)" : "Optional", autocomplete: "off" });
  return h("div", {},
    h("label", {}, "Folders to search for personal files (one per line)"), folders,
    h("label", {}, "Search automatically every"), h("div", { class: "row" }, every, h("span", { class: "muted" }, "days (0 = only when you press Search now)")),
    h("label", {}, "Private folder"), priv,
    h("p", { class: "muted small" }, "Where \"Move to private folder\" puts files: a folder on this PC only, so it mustn't be synced to the cloud, public or inside a git repository. Your drive's BitLocker encryption protects it if the PC is lost or stolen."),
    h("label", {}, "Check permissions every"), h("div", { class: "row" }, permEvery, h("span", { class: "muted" }, "days")),
    h("label", {}, "Have I Been Pwned API key (for email checks)"), key,
    h("div", { class: "row", style: "margin-top:18px" },
      btn("Save", async () => {
        await api("/api/settings", { method: "PUT", json: { scan_folders: folders.value.split("\n").map(x => x.trim()).filter(Boolean),
          private_folder: priv.value.trim(), scan_every_days: Number(every.value) || 0, permissions_every_days: Number(permEvery.value) || 0,
          hibp_key: key.value.trim() } });
        toast("Saved."); render();
      }, "primary"),
      s.hibp_key_set ? btn("Forget the key", async () => { await api("/api/settings/hibp-key", { method: "DELETE" }); render(); }) : null));
}

render();
