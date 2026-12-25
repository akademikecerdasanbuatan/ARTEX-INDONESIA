/* ARTEX-INDONESIA — Konsol Operator.
 * Graf aset live, feed keputusan purple-team, antrean approval (manusia di
 * jalur), temuan, dan kill switch. Approver dicatat SERVER dari identitas
 * terautentikasi — bukan dari input bebas di halaman ini.
 */
(function () {
  "use strict";
  const { $, el, jget, jpost, bootstrap, can, fmtTime } = window.ARTEX;
  const NS = "http://www.w3.org/2000/svg";
  const svgEl = (t, a) => { const e = document.createElementNS(NS, t); for (const k in a) e.setAttribute(k, a[k]); return e; };
  // RiskTier is an IntEnum: the API serialises it as its number.
  const TIERS = ["PASSIVE", "ACTIVE_LOW", "ACTIVE_HIGH", "EXPLOIT", "DESTRUCTIVE"];
  const tierName = (t) => (typeof t === "number" && TIERS[t]) ? TIERS[t] : String(t == null ? "" : t);
  const drafts = {};          // catatan approval yang sedang diketik (bertahan antar-refresh)
  let lastApprovalKey = "";

  async function stopRun() {
    if (!can("admin")) { alert("Perlu peran admin untuk STOP."); return; }
    if (!confirm("Hentikan seluruh run? Kill switch akan aktif dan approval yang menunggu dibatalkan.")) return;
    const res = await jpost("api/control/stop", {});
    if (res.error) alert("Gagal: " + res.error);
    refresh();
  }

  async function decide(id, granted, btns) {
    const verb = granted ? "MENYETUJUI" : "MENOLAK";
    if (!confirm("Anda akan " + verb + " aksi ini. Keputusan dicatat di audit chain atas nama Anda. Lanjutkan?")) return;
    btns.forEach((b) => { b.disabled = true; });
    const res = await jpost("api/approvals/decide", { approval_id: id, granted, note: drafts[id] || "" });
    if (res.error) { alert("Gagal: " + res.error); btns.forEach((b) => { b.disabled = false; }); }
    delete drafts[id];
    lastApprovalKey = "";
    refresh();
  }

  function renderGraph(g) {
    const svg = $("#graph");
    svg.textContent = "";
    const hosts = g.nodes.filter((n) => n.kind === "host");
    const svcs = g.nodes.filter((n) => n.kind === "service");
    const pos = {};
    hosts.forEach((h, i) => { pos[h.id] = [190, 40 + i * Math.min(70, 280 / Math.max(hosts.length, 1))]; });
    svcs.forEach((s, i) => { pos[s.id] = [430, 40 + i * Math.min(48, 280 / Math.max(svcs.length, 1))]; });
    g.edges.forEach((e) => {
      const a = pos[e.src], b = pos[e.dst];
      if (a && b) svg.append(svgEl("path", { d: `M${a[0]},${a[1]} C${(a[0] + b[0]) / 2},${a[1]} ${(a[0] + b[0]) / 2},${b[1]} ${b[0]},${b[1]}`,
        fill: "none", stroke: "#4a4452", "stroke-width": 1.2 }));
    });
    g.nodes.forEach((n) => {
      const p = pos[n.id]; if (!p) return;
      const host = n.kind === "host";
      const col = host ? "#d4ae5a" : "#d0202b";
      svg.append(svgEl("circle", { cx: p[0], cy: p[1], r: host ? 8 : 6, fill: col, "fill-opacity": 0.22, stroke: col, "stroke-width": 1.6 }));
      const t = svgEl("text", { x: p[0] + (host ? -14 : 14), y: p[1] + 4, "text-anchor": host ? "end" : "start" });
      t.textContent = n.label;
      svg.append(t);
    });
    if (!g.nodes.length) {
      const t = svgEl("text", { x: 320, y: 170, "text-anchor": "middle" });
      t.textContent = "belum ada aset"; svg.append(t);
    }
    $("#graphSum").textContent = `${hosts.length} host · ${svcs.length} layanan`;
  }

  function renderApprovals(list) {
    const box = $("#approvals");
    const key = JSON.stringify(list.map((a) => a.approval_id)) + "|" + can("approver");
    if (key === lastApprovalKey) return;   // jangan hapus input catatan yang sedang diketik
    lastApprovalKey = key;
    box.textContent = "";
    if (!list.length) { box.append(el("div", "empty", "Tidak ada aksi menunggu persetujuan.")); return; }
    list.forEach((a) => {
      const ac = a.action || {};
      const card = el("div", "appr");
      const t = el("div", "t", `${ac.tool || "?"} → ${ac.target || "?"} `);
      t.append(el("span", "pill p-require_approval", tierName(ac.tier)));
      if (ac.provenance === "tainted") t.append(el("span", "pill p-deny", "tainted"));
      const meta = el("div", "meta");
      meta.append(el("div", null, a.reason || ""), el("div", "muted", "Alasan planner: " + (ac.rationale || "-")),
        el("div", "muted", "Diminta: " + fmtTime(a.requested_at)));
      card.append(t, meta);
      if (can("approver")) {
        const note = el("input"); note.type = "text"; note.placeholder = "Catatan keputusan (opsional, masuk audit)";
        note.value = drafts[a.approval_id] || "";
        note.setAttribute("aria-label", "Catatan keputusan");
        note.addEventListener("input", () => { drafts[a.approval_id] = note.value; });
        const row = el("div", "row");
        const yes = el("button", "btn btn-ok btn-sm", "✔ Setujui"); yes.type = "button";
        const no = el("button", "btn btn-no btn-sm", "✘ Tolak"); no.type = "button";
        yes.addEventListener("click", () => decide(a.approval_id, true, [yes, no]));
        no.addEventListener("click", () => decide(a.approval_id, false, [yes, no]));
        row.append(yes, no);
        card.append(note, row);
      } else {
        card.append(el("div", "muted", "Peran Anda tidak dapat memutuskan approval (perlu approver)."));
      }
      box.append(card);
    });
  }

  function renderTelem(rows) {
    const box = $("#telem");
    box.textContent = "";
    if (!rows.length) { box.append(el("div", "empty", "belum ada event")); return; }
    rows.slice().reverse().forEach((r) => {
      const oc = String(r.outcome || "");
      const known = ["allow", "deny", "require_approval", "ok", "fail", "granted", "refused"].includes(oc);
      const d = el("div");
      d.append(el("span", "pill " + (known ? "p-" + oc : "p-other"), oc || "—"),
        el("span", "muted", String(r.kind || "").padEnd(9)),
        document.createTextNode(` ${r.tool || ""} → ${r.target || ""} `),
        el("span", "muted", `[${tierName(r.tier)}]`));
      d.title = r.correlation_id ? "correlation_id " + r.correlation_id : "";
      box.append(d);
    });
  }

  function renderFindings(fs) {
    const box = $("#findings");
    box.textContent = "";
    if (!fs.length) { box.append(el("div", "empty", "belum ada temuan")); return; }
    fs.forEach((f) => {
      const sev = String(f.severity || "info").toLowerCase();
      const d = el("div", "find");
      const head = el("div");
      head.append(el("span", "sev sev-" + (["critical", "high", "medium", "low", "info"].includes(sev) ? sev : "info"), sev),
        document.createTextNode(f.title || ""));
      d.append(head, el("div", "muted", `${f.asset_identifier || ""} · ${f.status || ""} · keyakinan ${f.confidence || ""}`));
      box.append(d);
    });
  }

  function kv(dl, rows) {
    dl.textContent = "";
    rows.forEach(([k, v]) => { dl.append(el("dt", null, k), el("dd", null, v)); });
  }

  async function refresh() {
    try {
      const s = await jget("api/state");
      const armed = $("#armed");
      armed.className = "badge " + (s.armed ? "b-armed" : "b-dry");
      armed.textContent = s.killswitch ? "Dihentikan" : (s.armed ? "Armed" : "Dry-run");
      if (s.killswitch) armed.className = "badge b-bad";
      const au = $("#audit");
      au.className = "badge " + (s.audit_ok ? "b-ok" : "b-bad");
      const ap0 = s.audit_protection;
      const weak = !ap0.signed || !ap0.anchored || ap0.anchor_error;
      if (s.audit_ok && weak) au.className = "badge b-warn";
      au.textContent = "Audit " + (!s.audit_ok ? "GAGAL" : !ap0.signed ? "tanpa tanda tangan" : !ap0.anchored ? "tanpa hash luar" : ap0.anchor_error ? "hash luar terputus" : "valid");
      const pe = $("#pend");
      pe.textContent = s.pending_approvals + " approval";
      pe.className = "badge " + (s.pending_approvals ? "b-warn" : "b-ok");
      const e = s.engagement;
      kv($("#meta"), [
        ["Klien", e.client], ["Engagement", e.id], ["Surat tugas", e.authorization_ref],
        ["Disahkan", e.authorized_by], ["Berlaku s/d", e.valid_until], ["Tier otomatis", e.max_auto_tier],
        ["Sidik jari RoE", e.roe_signature + "… (" + (e.roe_signed ? "bertanda tangan sah" : "belum ditandatangani") + ")"],
        ["Aset / attempt", `${s.graph.assets} / ${s.graph.attempts} (gagal ${s.graph.failures})`],
        ["Temuan", `${s.findings_confirmed} terkonfirmasi · ${s.findings_hypothesis} hipotesis`],
      ]);
      const [g, ap, te, fi] = await Promise.all([jget("api/graph"), jget("api/approvals"),
        jget("api/telemetry?limit=80"), jget("api/findings")]);
      renderGraph(g); renderApprovals(ap); renderTelem(te); renderFindings(fi);
      $("#foot").textContent = "Diperbarui " + new Date().toLocaleTimeString("id-ID") + " · " + (s.audit_msg || "");
    } catch (err) {
      $("#foot").textContent = "Koneksi terputus: " + err.message;
    }
  }

  (async () => {
    const ok = await bootstrap();
    if (!ok) return;
    if (!can("viewer")) {        // pengawas atau tanpa peran: jangan minta data konsol
      const main = $("main");
      main.textContent = "";
      const box = el("div", "empty", "Peran Anda tidak memiliki akses ke Konsol Operator. ");
      const a = el("a", null, "Buka Portal Pengawas"); a.href = "regulator";
      if (can("regulator")) box.append(a);
      main.append(box);
      $("#foot").textContent = "";
      return;
    }
    const stop = $("#stopBtn");
    stop.hidden = !can("admin");
    stop.addEventListener("click", stopRun);
    refresh();
    setInterval(refresh, 1500);
  })();
})();
