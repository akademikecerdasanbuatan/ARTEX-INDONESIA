# Profil per-subsektor

Template engagement siap pakai di `config/profiles/`. Masing-masing berisi
scope allow (UAT/staging + twin), **deny-list** sistem kritis, window uji
konservatif, dan konfigurasi digital-twin. **Isi dengan aset nyata dan dasar
otorisasi sebelum dipakai.**

Jalankan: `python3 examples/run_console.py --profile <nama>`
Daftar: `python3 -c "import sys;sys.path.insert(0,'src');from artex_id.profiles import list_profiles;print(list_profiles())"`

| Profil | Deny-list inti | Window | RPS | Dasar / penekanan |
|---|---|---|---|---|
| `perbankan` | core banking (CBS), segmen kartu, switch ATM/EDC, ibank produksi | 17:00–21:00 | 5.0 | POJK 11/2022 + SEOJK 29/2022 |
| `asuransi` | DB polis/nasabah (PII), klaim produksi | 17:00–22:00 | 5.0 | PII kesehatan/klaim → UU PDP |
| `pasar-modal` | matching/order engine, koneksi bursa/kliring/KSEI, trading produksi | 09:00–13:00 (luar jam bursa) | 2.0 | Ketersediaan utama; POST dikecualikan (bisa=order) |
| `sistem-pembayaran` | settlement/switching, gateway BI-FAST/SKNBI/RTGS, API produksi | 18:00–20:00 | 1.0 | BI (PBI SP + PADG); EXPLOIT dilarang; POST dikecualikan |
| `fintech` | API produksi, IdP/IAM, ledger produksi | (staging: bebas) | 8.0 | POJK 3/2024; API-first/SNAP/IAM |

> Window ditulis UTC pada template — sesuaikan ke WIB/WITA/WIT dan ke window
> pemeliharaan yang disepakati klien. Semua window & jam di atas adalah
> contoh, bukan anjuran operasional.

## Pola umum tiap profil
- `max_auto_tier: ACTIVE_LOW` — hanya recon/deteksi non-intrusif yang auto;
  sisanya butuh manusia.
- `forbidden_tiers` minimal `[DESTRUCTIVE]` (sistem pembayaran menambah
  `EXPLOIT` agar pembuktian dampak tak pernah di produksi).
- `excluded_http_methods` minimal `[DELETE, PUT, PATCH]`; pasar modal &
  sistem pembayaran menambah `POST` karena bisa berarti order/transaksi.
- `sandbox.enabled: true` dengan `net_mappings` dari segmen core ke twin
  terisolasi (lihat `docs/SANDBOX.md`).
- `siem.jsonl` + `siem.cef_syslog` aktif untuk purple-teaming; webhook off.

## Menyesuaikan
1. Ganti domain/host/CIDR placeholder dengan aset nyata.
2. Perluas deny-list: semua sistem yang menyentuh dana, data nasabah, atau
   ketersediaan layanan kritis.
3. Pastikan `twin_scope` ada di scope allow dan `net_mappings` menunjuk ke
   twin yang benar-benar terisolasi.
4. Isi `authorized_by` + `authorization_ref` dari surat tugas.
5. Tuntaskan checklist `COMPLIANCE-MAPPING.md §4` sebelum arm.
