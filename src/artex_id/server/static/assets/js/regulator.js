/* ARTEX-INDONESIA — Portal Pengawas (read-only).
 * Verifikasi audit.jsonl yang diserahkan LJK, checklist kepatuhan RoE,
 * dan laporan. Tidak ada endpoint yang mengubah engagement dipanggil di sini.
 */
(function () {
  "use strict";
  const { $, esc, el, jget, jpost, bootstrap, fmtTime } = window.ARTEX;
  const STATUS = { pass: "Lolos", warn: "Tinjau", fail: "Gagal" };

  /* ---------- markdown minimal & aman (escape dulu, baru format) ---------- */
  // Laporan menulis teks dari target sebagai \X (escape Markdown). Karakter itu
  // dan isi `kode` disisihkan dulu supaya tidak ikut diformat.
  function inline(s) {
    const kept = [];
    const keep = (html) => "\uE000" + (kept.push(html) - 1) + "\uE001";
    return esc(s.replace(/[\uE000\uE001]/g, "").replace(/\\([!-/:-@[-`{-~])|`([^`]+)`/g,
      (m, ch, code) => keep(ch ? esc(ch) : "<code>" + esc(code) + "</code>")))
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
      .replace(/(^|[^\w])_([^_]+)_(?=[^\w]|$)/g, "$1<em>$2</em>")
      .replace(/\uE000(\d+)\uE001/g, (m, i) => kept[i]);
  }
  function renderMarkdown(md) {
    const out = [];
    let list = false;
    const close = () => { if (list) { out.push("</ul>"); list = false; } };
    md.split("\n").forEach((line) => {
      let m;
      if ((m = line.match(/^(#{1,3})\s+(.*)$/))) { close(); out.push(`<h${m[1].length}>${inline(m[2])}</h${m[1].length}>`); }
      else if ((m = line.match(/^\s*-\s+(.*)$/))) { if (!list) { out.push("<ul>"); list = true; } out.push(`<li>${inline(m[1])}</li>`); }
      else if ((m = line.match(/^>\s?(.*)$/))) { close(); out.push(`<blockquote>${inline(m[1])}</blockquote>`); }
      else if (line.trim()) { close(); out.push(`<p>${inline(line)}</p>`); }
      else close();
    });
    close();
    return out.join("");
  }

  async function loadReport() {
    const r = await jget("api/report");
    $("#report").innerHTML = renderMarkdown(r.markdown || "");   // aman: semua teks sudah di-escape
  }

  async function loadCompliance() {
    const c = await jget("api/compliance");
    const ov = $("#overall");
    ov.className = "overall ov-" + c.overall;
    ov.textContent = "";
    const big = el("span", "big", c.overall === "pass" ? "Patuh" : c.overall === "warn" ? "Perlu tinjauan" : "Tidak patuh");
    const counts = el("span", "counts");
    counts.append(el("span", "pill p-pass", c.counts.pass + " lolos"), el("span", "pill p-warn", c.counts.warn + " tinjau"),
      el("span", "pill p-fail", c.counts.fail + " gagal"));
    ov.append(big, counts);
    const badge = $("#overallBadge");
    badge.className = "badge " + ({ pass: "b-ok", warn: "b-warn", fail: "b-bad" }[c.overall]);
    badge.textContent = "Kepatuhan: " + big.textContent;

    const ul = $("#checks");
    ul.textContent = "";
    c.checks.forEach((k) => {
      const li = el("li");
      const st = el("span", null);
      st.append(el("span", "pill p-" + k.status, STATUS[k.status] || k.status));
      const body = el("div");
      body.append(el("div", "ct", k.title), el("div", "cd", k.detail), el("div", "cb", k.basis));
      li.append(st, body);
      ul.append(li);
    });

    const dl = $("#eng");
    dl.textContent = "";
    [["Klien", c.client], ["Engagement", c.engagement_id], ["Mode", c.armed ? "ARMED (alat aktif)" : "DRY-RUN"],
      ["Sidik jari RoE", c.roe_signature]].forEach(([k, v]) => {
      const dd = el("dd", k === "Sidik jari RoE" ? "hash" : null, v);
      dl.append(el("dt", null, k), dd);
    });
  }

  /* ---------- verifikasi berkas ---------- */
  const MAX = 20 * 1024 * 1024;
  async function verify(file) {
    const box = $("#vres");
    box.hidden = false;
    box.className = "vres";
    box.textContent = "Memverifikasi " + file.name + "…";
    const want = $("#expectedHash").value.trim();
    if (file.size > MAX) { box.className = "vres bad"; box.textContent = "Berkas melebihi 20 MB."; return; }
    const res = await jpost("api/tools/verify-audit" + (want ? "?expected_hash=" + encodeURIComponent(want) : ""), await file.text(), true);
    box.textContent = "";
    if (res.error) { box.className = "vres bad"; box.append(el("div", "vt", "Gagal"), el("p", null, res.error)); return; }
    const full = res.signature_checked && res.expected_hash_checked;
    box.className = "vres " + (!res.ok ? "bad" : full ? "ok" : "part");
    box.append(el("div", "vt", !res.ok ? "TIDAK VALID" : full ? "VALID — tanda tangan sah, hash luar cocok" : res.signature_checked ? "TANDA TANGAN SAH — kelengkapan belum diperiksa" : "RANTAI UTUH — keaslian belum terbukti"),
      el("p", null, (res.ok ? "" : "Integritas gagal: ") + res.message));
    if (res.ok && !res.signature_checked) box.append(el("p", null, "Server ini tidak memiliki kunci audit, sehingga tanda tangan tidak diperiksa. Rantai hash saja dapat dihitung ulang oleh siapa pun yang mengubah berkas."));
    if (res.ok && !res.expected_hash_checked) box.append(el("p", null, "Pemotongan catatan terakhir belum diperiksa. Isi hash yang tersimpan di luar server, lalu unggah lagi."));
    const dl = el("dl", "kv");
    const kinds = Object.entries(res.kinds || {}).map(([k, v]) => `${k}: ${v}`).join(" · ");
    [["Berkas", `${file.name} (${(res.bytes / 1024).toFixed(1)} KB)`], ["Jumlah peristiwa", String(res.events)],
      ["Engagement", (res.engagements || []).join(", ") || "—"],
      ["Periode", res.first_at ? `${fmtTime(res.first_at)} → ${fmtTime(res.last_at)}` : "—"],
      ["Aktor", (res.actors || []).join(", ") || "—"], ["Jenis peristiwa", kinds || "—"],
      ["Hash kepala", res.head_hash || "—"]].forEach(([k, v]) => {
      dl.append(el("dt", null, k), el("dd", k === "Hash kepala" ? "hash" : null, v));
    });
    box.append(dl);
  }

  function wireUpload() {
    const input = $("#auditFile"), drop = $("#drop");
    input.addEventListener("change", () => { if (input.files[0]) verify(input.files[0]); input.value = ""; });
    ["dragenter", "dragover"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add("over"); }));
    ["dragleave", "drop"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
    drop.addEventListener("drop", (e) => { const f = e.dataTransfer.files[0]; if (f) verify(f); });
  }

  async function refresh() {
    try {
      await Promise.all([loadCompliance(), loadReport()]);
      $("#foot").textContent = "Diperbarui " + new Date().toLocaleTimeString("id-ID");
    } catch (err) {
      $("#foot").textContent = "Koneksi terputus: " + err.message;
    }
  }

  (async () => {
    const ok = await bootstrap();
    if (!ok) return;
    wireUpload();
    $("#refreshReport").addEventListener("click", refresh);
    refresh();
    setInterval(loadCompliance, 5000);
  })();
})();
