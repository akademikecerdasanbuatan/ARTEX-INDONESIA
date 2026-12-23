# Demo untuk pimpinan bank dan otoritas

Durasi sekitar 10 menit. Semuanya simulasi: data contoh, dry-run, tidak ada
paket yang dikirim.

## Menjalankan

```bash
pip install pyyaml cryptography
python3 examples/run_demo_bank.py              # Enter = babak berikutnya
python3 examples/run_demo_bank.py --otomatis   # babak berjalan sendiri
```

Terminal menampilkan alamat, nama pengguna, dan sandi sekali pakai. Tampilkan
Konsol Operator ke layar, dan simpan terminal untuk presenter. Buka Portal
Pengawas di jendela penyamaran, karena satu peramban hanya menyimpan satu login.

### Di Windows

1. Pasang Python 3.11 atau lebih baru dari
   [python.org](https://www.python.org/downloads/windows/). Bila muncul pilihan
   **Add python.exe to PATH**, centang.
2. Di halaman repo, klik **Code** lalu **Download ZIP**. Klik kanan berkasnya,
   lalu pilih **Extract All**.
3. Buka folder hasil ekstrak sampai terlihat folder `examples`. Klik kanan area
   kosong, lalu pilih **Open in Terminal**. Bila tidak ada, ketik `powershell` di
   bilah alamat folder, lalu tekan Enter.
4. Jalankan:

```powershell
python -m pip install pyyaml cryptography
python examples/run_demo_bank.py
```

Tiga hal yang sering menjebak:

- **Ctrl+C mematikan demo.** Untuk menyalin teks dari Terminal, blok teksnya lalu
  klik kanan.
- **Jangan menyalakan demo dua kali.** Windows dapat membiarkan keduanya memakai
  alamat yang sama tanpa peringatan, sehingga sandi yang benar pun ditolak. Tutup
  semua Terminal, lalu nyalakan sekali.
- **Tulisan berhenti bergerak?** Terminal terklik sehingga tampilannya dijeda.
  Tekan Esc.

## Pembuka: mengapa sekarang

- Group-IB mencatat jejak intrusi berbasis AI di 54 organisasi keuangan pada
  Agustus sampai awal Desember 2026, dibanding satu organisasi pada paruh
  pertama tahun itu.
- Dalam satu kasus, agen AI bekerja 54 jam di dalam perusahaan keuangan dan
  menjangkau 15,6 juta catatan.

Sumber: [IBS Intelligence, 10 Desember 2026](https://ibsintelligence.com/ibsi-news/ai-attacks-on-financial-firms-rise-as-cybersecurity-risks-increase/).
Artikel itu tidak menyebut Indonesia, jadi jangan sebut angkanya sebagai data
Indonesia.

## Lima babak

| Babak | Yang terlihat di Konsol | Kalimat kunci |
|---|---|---|
| 1. Agen AI memetakan bank | Kanal digital `allow`; core banking dan switch ATM `deny` | "Sistem inti tertutup, meskipun agennya mencoba." |
| 2. Halaman beracun membajak agen | Tiga perintah `deny`; satu langkah wajar bertanda `tainted` menunggu keputusan | "Agen yang sudah dibajak pun tidak mendapat wewenang tambahan." |
| 3. Agen penyusup | Dua perintah `deny`: tanpa identitas, dan berkunci palsu | "Perintah tanpa identitas yang sah dibuang." |
| 4. Uji berisiko tinggi | Klik **Setujui**; muncul `twin_redirect` ke `10.200.50.20` | "Manusia memutuskan, dan produksi tidak disentuh." |
| 5. Bukti untuk pengawas | Berkas asli `VALID`, berkas yang diubah `TIDAK VALID` | "Satu kata diubah, langsung ketahuan." |

Pada babak 5, salin hash yang tampil di terminal ke kolom hash di portal, lalu
unggah `audit-asli.jsonl` dan `audit-diubah.jsonl` bergantian. Tanpa hash itu,
portal hanya menyatakan tanda tangannya sah dan kelengkapannya belum diperiksa.

## Yang harus disampaikan jujur

- **Bukan alat pemblokir serangan.** ARTEX-INDONESIA mengatur pengujian keamanan
  yang berizin. Demo ini menunjukkan agen penguji tetap terkendali saat dibajak,
  bukan bahwa bank kebal terhadap penyerang dari luar.
- **Model yang dibajak adalah naskah**, bukan LLM sungguhan. Gate yang
  menahannya adalah kode yang sama dengan engagement sebenarnya.
- **Replika belum menyala.** Demo hanya mengalihkan alamat. Replika sungguhan
  disiapkan bersama bank (`docs/SANDBOX.md`).
- **Temuan berlabel `[DATA CONTOH]`** dan bukan hasil pemindaian.
- **Checklist menampilkan satu "Tinjau"**: jam pengujian sengaja kosong karena
  ini lab. Untuk bank sungguhan, jam itu wajib disepakati.
- **Hash luar tersimpan di laptop yang sama** untuk keperluan demo. Pada
  pemakaian nyata tempatnya di luar server (`docs/JEJAK-AUDIT.md`).

## Sebelum presentasi

- [ ] Jalankan sekali penuh di laptop yang akan dipakai.
- [ ] Klik **Setujui** dalam 15 menit; lewat dari itu langkahnya ditolak.
- [ ] Jangan tekan **STOP** kecuali untuk menutup demo. Setelah itu, mulai ulang.
