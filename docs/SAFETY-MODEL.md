# Safety & Operating Model

Aturan operasi yang membuat platform ini aman dipakai di lingkungan jasa
keuangan. Kontrol kode (scope/policy/approval/audit) perlu didampingi
disiplin operasional di bawah ini.

## 1. Garis merah (tidak pernah dilanggar)
- **Tanpa otorisasi tertulis, tidak ada run.** RoE tanpa `authorization_ref`
  yang sah = tidak dijalankan.
- **Default-deny scope.** Target ambigu ditolak. Pemeriksaan scope, twin, dan
  alat membaca target lewat satu parser (`target.py`), sehingga host yang
  disetujui sama dengan host yang dihubungi alat. Batasnya:
  - Aturan `url_prefix` membatasi target yang diberikan ke alat, bukan setiap
    permintaan di dalamnya. Templat nuclei dapat meminta jalur lain di host yang
    sama. Untuk melindungi suatu jalur, larang seluruh host-nya.
  - Pada mode armed, nama host yang mengarah ke alamat terlarang ditolak. Alat
    mencari alamatnya lagi sendiri, jadi DNS yang berubah di antaranya tidak
    tertangkap. Batasi juga lewat firewall jaringan.
- **EXPLOIT/DESTRUCTIVE tidak pernah auto.** Pembuktian dampak = manusia,
  out-of-band, dalam window, dengan tim insiden klien siaga.
- **Produksi settlement/core = deny-list.** Tidak disentuh.
- **Tidak ada kode eksploitasi di control plane.** Kapabilitas ditambah
  sebagai adapter alat terotorisasi.

## 2. Mode arming
- Default **DRY-RUN**: tidak ada paket ke target; setiap aksi hanya
  dideskripsikan + dicatat. Gunakan untuk uji konfigurasi, review RoE, demo.
- **ARMED** adalah keputusan eksplisit per-engagement (`armed=True`), hanya
  setelah checklist `COMPLIANCE-MAPPING.md §4` tuntas. Orchestrator menolak
  arming (`ArmingError`, tercatat sebagai `arming_refused`) bila tanda tangan
  RoE tidak sah atau ada pemeriksaan berstatus `fail`. Status `warn` tidak
  memblokir, tetapi dicatat di `run_start`. Butir checklist yang tidak bisa
  diperiksa kode (mis. persetujuan HR/Legal) tetap tanggung jawab manusia.

### Menandatangani RoE
```bash
# di komputer penandatangan, sekali saja
python examples/sign_roe.py keygen --private roe_private.pem --public roe_public.pem
# setiap RoE baru atau berubah; menulis config/engagement.yaml.sig
python examples/sign_roe.py sign --config config/engagement.yaml --private roe_private.pem
# di server ARTEX: hanya kunci publik
python examples/run_console.py --config config/engagement.yaml --armed --roe-pubkey roe_public.pem
```
- Kunci privat tidak boleh berada di server ARTEX. Pakai pasangan kunci yang
  berbeda dari kunci audit.
- Serahkan kunci publik lewat jalur terpisah dan cocokkan id kuncinya dengan
  penandatangan. Siapa pun yang bisa mengganti berkas kunci publik di server
  bisa mengganti pihak yang dipercaya.
- Tanda tangan mencakup seluruh isian RoE. Blok `sandbox`, `seed_hosts`, dan
  `siem` pada YAML yang sama **tidak** tercakup.

## 3. Isolasi runtime (rekomendasi deployment)
- Self-host di VPC/on-prem milik LJK; data uji tidak keluar yurisdiksi (PDP).
- Runner di segmen terisolasi; egress allowlist; tidak ada akses ke sistem
  internal LJK selain aset dalam scope.
- Secrets (token model, kredensial uji) di secret manager, bukan di RoE.
- Uji berisiko di sandbox/digital-twin bila memungkinkan.

## 4. Data & privasi (UU PDP)
- Minimisasi: tangkap hanya yang perlu untuk bukti.
- Bukti disamarkan otomatis sebelum disimpan (`pii.py`): NIK, NPWP, kartu,
  email, nomor ponsel, nama/rekening/alamat/saldo yang diawali nama isiannya,
  serta sandi, token, dan cookie. Nilai asli tidak disimpan dan tidak bisa
  dipulihkan. **Batas:** nama atau alamat di dalam kalimat bebas tidak dikenali,
  jadi manusia tetap memeriksa bukti sebelum laporan dibagikan.
- Retensi terbatas + penghapusan terjadwal pasca-laporan.

## 5. Human-in-command
- `KillSwitch` (file `STOP` di workdir) menghentikan run, termasuk alat yang
  sedang berjalan (dalam sekitar satu detik).
- Approval oleh manusia bernama; tercatat (siapa, kapan, catatan).
- Tidak ada "approve all"; agen tidak bisa menyetujui atas nama manusia.

### Laju permintaan
`max_requests_per_second` diteruskan ke alat. Batas yang perlu diketahui: pada
nmap, batas itu berlaku untuk pemindaian port; deteksi versi (`-sV`) hanya
dibatasi satu koneksi pada satu waktu. Pada nuclei batasnya rata-rata per
detik; dalam uji lokal dengan batas 5, satu detik tersibuk memuat 8 permintaan.

## 6. Integritas jejak
- Audit log hash-chained dan bertanda tangan (`docs/JEJAK-AUDIT.md`); jalankan `AuditLog.verify()` sebelum menerbitkan
  laporan. Chain yang gagal verifikasi = laporan tidak tepercaya.
- Sidik jari seluruh isi RoE dan status tanda tangannya tertanam di event
  `run_start`; perubahan isian apa pun terdeteksi.

## 7. Pasca-insiden / forensik
- Audit chain + evidence store menjadi dasar rekonstruksi kronologi.
- Ekspor ke SIEM dengan korelasi-ID untuk purple-teaming & pembuktian
  coverage deteksi.
