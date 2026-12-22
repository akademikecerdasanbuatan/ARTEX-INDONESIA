# Jejak audit: tanda tangan, hash di luar server, dan pemeriksaan

## Apa yang melindungi dari apa

| Lapis | Mendeteksi | Tidak mendeteksi |
|---|---|---|
| Rantai hash (selalu aktif) | suntingan ceroboh, berkas rusak | orang yang menghitung ulang rantai; pemotongan akhir |
| Tanda tangan Ed25519 (`--audit-key`) | perubahan, penghapusan, penyisipan, penukaran oleh siapa pun tanpa kunci privat | pemotongan akhir; pemalsuan oleh pemegang kunci |
| Hash di luar server (`--audit-anchor`, `--audit-anchor-url`) | pemotongan, penghapusan berkas, penulisan ulang oleh pemegang kunci | peristiwa yang belum sempat dikirim; pemalsuan peristiwa **baru** oleh pemegang kunci |

Kunci privat harus ada di server agar konsol bisa menandatangani. Karena itu
orang dengan akses root server dapat menandatangani peristiwa palsu yang baru.
Yang tidak bisa ia lakukan adalah mengubah riwayat yang hash-nya sudah tersimpan
di tempat yang tidak ia kuasai.

## Menyiapkan

```bash
pip install cryptography
export PYTHONPATH=src
python -m artex_id.audit_tool keygen --private ~/artex-audit.key --public ~/artex-audit.pub
python examples/run_console.py --audit-key ~/artex-audit.key --audit-anchor /mnt/worm/anchors.jsonl
```

- **Kunci privat** disimpan di luar repo (konsol menolak kunci di dalam repo atau
  yang dapat dibaca semua pengguna). Tambahkan `--passphrase` pada `keygen` untuk
  menguncinya; konsol membaca frasa dari `ARTEX_AUDIT_KEY_PASSPHRASE`. Gunakan
  kunci yang berbeda dari kunci penanda tangan RoE.
- **Kunci publik** diserahkan ke pengawas sebelum pengujian dimulai, lewat
  jalur yang tidak bergantung pada server ini.
- **Lokasi hash luar** harus dikelola unit lain, idealnya hanya-tambah (WORM).
  Berkas di disk yang sama tidak menambah perlindungan apa pun.
- **`--audit-anchor-url`** mengirim hash terbaru lewat HTTPS ke kolektor atau
  SIEM (token: `ARTEX_AUDIT_ANCHOR_TOKEN`). Konsol tidak dapat membacanya
  kembali, jadi pemotongan hanya terlihat saat pengawas memeriksa dengan catatan
  kolektor. Pakai bersama `--audit-anchor` bila memungkinkan.

Yang dikirim ke luar hanya ID engagement, nomor urut, hash, waktu, ID kunci, dan
tanda tangan. Tidak ada target atau temuan.

`--armed` menolak berjalan tanpa kunci dan hash luar. Dry-run tetap bisa tanpa
keduanya, dengan peringatan di konsol, laporan, dan checklist kepatuhan.

## Memeriksa secara mandiri (pengawas)

Hanya butuh repo ini, `audit.jsonl`, kunci publik, dan catatan hash luar. Tidak
perlu mengakses server LJK:

```bash
PYTHONPATH=src python -m artex_id.audit_tool verify audit.jsonl \
  --public-key artex-audit.pub --anchors anchors.jsonl --engagement ENG-2026-001
```

Kode keluar: `0` valid, `1` tidak valid, `2` tidak dapat diperiksa. Ambil
`anchors.jsonl` langsung dari pengelola penyimpanan luar, bukan dari LJK. Jejak
yang diekspor lebih awal daripada catatan hash terbaru akan dilaporkan terpotong;
minta ekspor baru.

## Setelah konsol dimulai ulang

Audit, temuan, dan STOP ada di `workdir/<engagement_id>/` (ubah dengan
`--workdir`). Konsol memeriksa seluruh jejak sebelum menambah catatan, dan
**menolak menyala** bila ada yang tidak cocok. Folder itu lalu menjadi bukti:
salin, selidiki, jangan dihapus.

| Pesan | Arti dan langkah |
|---|---|
| `is not signed` | jejak lama dibuat tanpa kunci; arsipkan foldernya, mulai yang baru |
| `signed by another key` | kunci diganti; satu engagement memakai satu kunci |
| `log is truncated` / `was rewritten` | catatan dihapus atau diubah; perlakukan sebagai insiden |
| `is not valid JSON` | berkas rusak, mis. server mati saat menulis; bandingkan dengan hash luar |
| `external hash store is empty or missing` | mount belum terpasang, atau hash luar baru dipakai: `audit_tool init-anchor` |

STOP dari admin tetap berlaku setelah konsol dimulai ulang. Cabut dengan
`--release-stop "alasan"`; alasannya tercatat. Ctrl+C tidak meninggalkan STOP.
Graph aset tidak disimpan, jadi pemetaan diulang dari awal setiap kali mulai.
