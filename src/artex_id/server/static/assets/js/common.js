/* ARTEX-INDONESIA — utilitas bersama Konsol & Portal Pengawas.
 * Semua data dari server dirender lewat textContent / esc() — tidak pernah
 * sebagai HTML mentah (rationale planner & observasi bisa berisi injeksi).
 * URL relatif ("api/...") agar aplikasi tetap jalan di bawah sub-path proxy.
 */
(function () {
  "use strict";
  const $ = (s, r = document) => r.querySelector(s);
  const esc = (v) => String(v == null ? "" : v).replace(/[&<>"']/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const el = (tag, cls, text) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  };
  const rank = { regulator: 1, viewer: 2, approver: 3, admin: 4 };
  const ME = { authenticated: false, role: null, username: null, auth_mode: "none" };

  function showLogin() {
    // SSO: sesi yang habis diperbarui dengan memuat ulang halaman (proxy lalu
    // mengalihkan ke IdP), bukan lewat form sandi lokal. Hanya bila tadinya
    // sudah masuk, supaya salah konfigurasi proxy tidak menjadi loop reload.
    if (ME.auth_mode === "proxy_header" && ME.authenticated) { location.reload(); return; }
    const o = $("#login");
    if (o && o.hidden) { o.hidden = false; const u = $("#lu"); if (u) u.focus(); }
  }

  async function jget(u) {
    const r = await fetch(u, { credentials: "same-origin" });
    if (r.status === 401) { showLogin(); throw new Error("autentikasi diperlukan"); }
    if (!r.ok) throw new Error("HTTP " + r.status);
    return r.json();
  }
  async function jpost(u, body, raw) {
    const r = await fetch(u, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": raw ? "application/x-ndjson" : "application/json" },
      body: raw ? body : JSON.stringify(body || {}),
    });
    if (r.status === 401) showLogin();
    let data;
    try { data = await r.json(); } catch (_) { data = { error: "HTTP " + r.status }; }
    return data;
  }

  async function bootstrap() {
    Object.assign(ME, await (await fetch("api/me", { credentials: "same-origin" })).json());
    const form = $("#loginForm");
    if (form) {
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const res = await jpost("api/login", { username: $("#lu").value, password: $("#lp").value });
        if (res.error) { $("#lerr").textContent = res.error; return; }
        location.reload();
      });
    }
    const out = $("#logoutBtn");
    if (out) out.addEventListener("click", async () => { await jpost("api/logout", {}); location.reload(); });
    if (ME.auth_mode !== "none" && !ME.authenticated) { showLogin(); return false; }
    if (ME.auth_mode !== "none") {
      const who = $("#who");
      if (who) { who.hidden = false; who.textContent = ME.username + " · " + (ME.role || "tanpa peran"); }
      if (out) out.hidden = ME.auth_mode !== "builtin";
    }
    return true;
  }

  const can = (role) => (rank[ME.role] || 0) >= (rank[role] || 99);
  const fmtTime = (iso) => { const d = new Date(iso); return isNaN(d) ? String(iso || "") : d.toLocaleString("id-ID"); };

  window.ARTEX = { $, esc, el, jget, jpost, bootstrap, can, ME, fmtTime, showLogin };
})();
