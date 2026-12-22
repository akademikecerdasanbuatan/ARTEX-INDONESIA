# Safety & Operating Model

Aturan operasi yang membuat platform ini aman dipakai di lingkungan jasa
keuangan. Kontrol kode (scope/policy/approval/audit) perlu didampingi
disiplin operasional di bawah ini.

## 1. Garis merah (tidak pernah dilanggar)
- **Tanpa otorisasi tertulis, tidak ada run.** RoE tanpa `authorization_ref`
  yang sah = tidak dijalankan.
- **Default-deny scope.** Target ambigu ditolak.
- **EXPLOIT/DESTRUCTIVE tidak pernah auto.** Pembuktian dampak = manusia,
  out-of-band, dalam window, dengan tim insiden klien siaga.
- **Produksi settlement/core = deny-list.** Tidak disentuh.
- **Tidak ada kode eksploitasi di control plane.** Kapabilitas ditambah
  sebagai adapter alat terotorisasi.

## 2. Mode arming
- Default **DRY-RUN**: tidak ada paket ke target; setiap aksi hanya
  dideskripsikan + dicatat. Gunakan untuk uji konfigurasi, review RoE, demo.
- **ARMED** adalah keputusan eksplisit per-engagement (`armed=True`), hanya
  setelah checklist `COMPLIANCE-MAPPING.md §4` tuntas.

## 3. Isolasi runtime (rekomendasi deployment)
- Self-host di VPC/on-prem milik LJK; data uji tidak keluar yurisdiksi (PDP).
- Runner di segmen terisolasi; egress allowlist; tidak ada akses ke sistem
  internal LJK selain aset dalam scope.
- Secrets (token model, kredensial uji) di secret manager, bukan di RoE.
- Uji berisiko di sandbox/digital-twin bila memungkinkan.

## 4. Data & privasi (UU PDP)
- Minimisasi: tangkap hanya yang perlu untuk bukti.
- Masking PII pada traffic capture & evidence.
- Retensi terbatas + penghapusan terjadwal pasca-laporan.

## 5. Human-in-command
- `KillSwitch` (file `STOP` di workdir) menghentikan seluruh run seketika.
- Approval oleh manusia bernama; tercatat (siapa, kapan, catatan).
- Tidak ada "approve all"; agen tidak bisa menyetujui atas nama manusia.

## 6. Integritas jejak
- Audit log hash-chained dan bertanda tangan (`docs/JEJAK-AUDIT.md`); jalankan `AuditLog.verify()` sebelum menerbitkan
  laporan. Chain yang gagal verifikasi = laporan tidak tepercaya.
- Tanda tangan RoE tertanam di event pertama; perubahan scope terdeteksi.

## 7. Pasca-insiden / forensik
- Audit chain + evidence store menjadi dasar rekonstruksi kronologi.
- Ekspor ke SIEM dengan korelasi-ID untuk purple-teaming & pembuktian
  coverage deteksi.
