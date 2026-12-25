# Memasang web app untuk banyak pengguna (nginx + TLS + SSO)

Panduan ini memasang konsol ARTEX-INDONESIA di satu server Linux sehingga
beberapa orang dapat membukanya lewat `https://`, masuk dengan akun SSO
organisasi, dan mendapat peran sesuai grupnya.

```
peramban ──TLS──> nginx :443 ──> konsol 127.0.0.1:8787   (peran & audit)
                     │
                     └─ periksa sesi ─> oauth2-proxy 127.0.0.1:4180 ──> IdP (SSO)
```

Aplikasi berjalan **dry-run**. Mode `--armed` bukan bagian dari panduan ini.

> **Batas yang perlu diketahui.** `examples/run_console.py` masih peluncur
> demo: ia menambahkan satu usulan ACTIVE_HIGH contoh (dan, dalam dry-run, satu
> layanan contoh) agar antrean approval bisa dicoba. Cocok untuk uji terima
> akses dan peran; belum untuk engagement sungguhan.

## 0. Yang disiapkan

| Kebutuhan | Keterangan |
|---|---|
| Server | Ubuntu 24.04 / Debian 12, akses root, sebaiknya khusus untuk aplikasi ini |
| Nama host | Contoh di sini `artex-console.soc.internal`; DNS mengarah ke server |
| Port masuk | 443 (dan 80 untuk pengalihan), dibatasi ke jaringan SOC / VPN |
| Sertifikat TLS | Dari CA internal atau publik, untuk nama host di atas |
| IdP | Mendukung OpenID Connect dan dapat mengirim klaim `email`, `groups` |

Berkas yang dipakai:

| Contoh di repo | Tujuan di server |
|---|---|
| `deploy/nginx.conf.example` | `/etc/nginx/sites-available/artex` |
| `deploy/oauth2-proxy.cfg.example` | `/etc/oauth2-proxy/artex.cfg` |
| `config/console_sso.example.yaml` | `/etc/artex/console_sso.yaml` |
| `deploy/nftables-artex.conf.example` | `/etc/artex/nftables-artex.conf` |
| `deploy/systemd/*.service.example` | `/etc/systemd/system/*.service` |

Semua perintah di bawah dijalankan sebagai root.

## 1. Daftarkan aplikasi di IdP

Buat klien OIDC *confidential* (authorization code + PKCE S256):

- Client ID: `artex-console`
- Redirect URI: `https://artex-console.soc.internal/oauth2/callback` (persis)

Buat empat grup dan masukkan anggotanya:

| Grup IdP | Peran | Boleh |
|---|---|---|
| `soc-pengawas` | regulator | hanya Portal Pengawas: checklist, laporan, unduh dan verifikasi audit |
| `soc-analyst` | viewer | membaca, memverifikasi audit, mengunduh laporan |
| `soc-lead` | approver | + menyetujui / menolak aksi |
| `soc-admin` | admin | + menekan STOP |

Pengawas (OJK/BI/BSSN) masuk ke `soc-pengawas`; viewer melihat seluruh data
engagement. Nama grup lain harus diganti di **dua** tempat pada langkah 4.

Aktifkan MFA di IdP untuk semua grup. Lalu sesuaikan dengan penyedianya:

- **Keycloak** — pada client scope *dedicated* klien, tambah mapper *Group
  Membership*: claim `groups`, **Full group path = Off** (bila On, grup
  terkirim sebagai `/soc-admin` dan ditolak), *Add to ID token* = On. Tambah
  juga mapper *Audience* untuk `artex-console`. Email pengguna harus
  berstatus *verified*.
- **Microsoft Entra ID** — issuer
  `https://login.microsoftonline.com/<TENANT_ID>/v2.0`. Di *Token
  configuration* tambahkan klaim grup dan klaim opsional `email` untuk ID
  token. Grup dikirim sebagai **Object ID**: pakai ID itu di langkah 4, bukan
  nama grup. Bila email ditolak sebagai belum terverifikasi, bicarakan dulu
  dengan admin IdP; jangan langsung mematikan pemeriksaannya.
- **Okta** — tambahkan klaim `groups` di authorization server dan ubah
  `scope` menjadi `"openid email profile groups"`.
- **Google Workspace** — tidak mengirim klaim `groups` lewat OIDC biasa, jadi
  konfigurasi ini tidak bisa dipakai apa adanya.

## 2. Pasang paket dan kode

```bash
apt update && apt install -y nginx nftables git curl python3 python3-yaml python3-cryptography openssl
useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin artex
useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin oauth2-proxy

git clone https://github.com/akademikecerdasanbuatan/ARTEX-INDONESIA /opt/artex
cd /opt/artex
```

oauth2-proxy dari rilis resmi, dengan pemeriksaan checksum:

```bash
V=v7.15.6; F=oauth2-proxy-$V.linux-amd64
U=https://github.com/oauth2-proxy/oauth2-proxy/releases/download/$V
cd "$(mktemp -d)"
curl -fsSLO $U/$F.tar.gz && curl -fsSLO $U/$F-sha256sum.txt
tar xzf $F.tar.gz
sha256sum -c $F-sha256sum.txt \
  && install -m 755 $F/oauth2-proxy /usr/local/bin/oauth2-proxy   # hanya bila "OK"
cd /opt/artex
```

Pantau rilis keamanan oauth2-proxy; komponen inilah yang menjaga pintu masuk.

## 3. Sertifikat TLS

```bash
install -d -m 755 /etc/ssl/artex
install -m 644 <sertifikat-dan-rantai>.crt /etc/ssl/artex/console.crt
install -m 600 <kunci-privat>.key          /etc/ssl/artex/console.key
```

`console.crt` berisi sertifikat server lebih dulu, lalu sertifikat perantara.
Untuk **mencoba di lab saja**, buat sertifikat sendiri (peramban akan memberi
peringatan):

```bash
install -d -m 755 /etc/ssl/artex
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -subj "/CN=artex-console.soc.internal" \
  -addext "subjectAltName=DNS:artex-console.soc.internal" \
  -keyout /etc/ssl/artex/console.key -out /etc/ssl/artex/console.crt
```

## 4. Salin dan sesuaikan konfigurasi

```bash
install -d -m 755 /etc/artex /etc/oauth2-proxy
install -m 644 config/demo.yaml                   /etc/artex/engagement.yaml
install -m 644 config/console_sso.example.yaml    /etc/artex/console_sso.yaml
install -m 644 deploy/nftables-artex.conf.example /etc/artex/nftables-artex.conf
install -m 644 deploy/oauth2-proxy.cfg.example    /etc/oauth2-proxy/artex.cfg
install -m 644 deploy/nginx.conf.example          /etc/nginx/sites-available/artex
install -m 644 deploy/systemd/artex-console.service.example /etc/systemd/system/artex-console.service
install -m 644 deploy/systemd/oauth2-proxy.service.example  /etc/systemd/system/oauth2-proxy.service

# Ganti nama host contoh di kedua berkas sekaligus:
sed -i 's/artex-console\.soc\.internal/NAMA.HOST.ANDA/g' \
  /etc/nginx/sites-available/artex /etc/oauth2-proxy/artex.cfg
```

Lalu sunting:

1. `/etc/oauth2-proxy/artex.cfg`: `oidc_issuer_url`, `client_id`, dan
   `allowed_groups`. Aktifkan `provider_ca_files` bila IdP memakai CA internal.
2. `/etc/artex/console_sso.yaml`: `group_role_map`. Grupnya **harus sama**
   dengan `allowed_groups`. Konsol memberi peran viewer kepada siapa pun yang
   lolos SSO, jadi `allowed_groups`-lah yang menutup pintu bagi pegawai lain.
3. `/etc/artex/engagement.yaml`: untuk uji terima, isi demo sudah cukup, tetapi
   periksa `valid_until` (contohnya berakhir 1 Januari 2027). Tanpa masa
   berlaku yang sah, semua aksi ditolak.

Buat dua berkas rahasia (client secret tidak tampil di layar atau riwayat shell):

```bash
( umask 077
  read -rsp 'Client secret dari IdP: ' S; printf %s "$S" > /etc/oauth2-proxy/client-secret; echo
  head -c 32 /dev/urandom > /etc/oauth2-proxy/cookie-secret )
chown root:oauth2-proxy /etc/oauth2-proxy/client-secret /etc/oauth2-proxy/cookie-secret
chmod 640               /etc/oauth2-proxy/client-secret /etc/oauth2-proxy/cookie-secret
```

Terakhir, siapkan kunci audit dan lokasi hash di luar server. Mount
`/mnt/artex-anchor` harus berada di mesin atau penyimpanan yang **tidak**
dikelola admin server ini (lihat [`JEJAK-AUDIT.md`](JEJAK-AUDIT.md)), dan
pengguna `artex` harus bisa menulis di sana.

```bash
PYTHONPATH=src python3 -m artex_id.audit_tool keygen \
  --private /etc/artex/audit.key --public /etc/artex/audit.pub
chown artex:artex /etc/artex/audit.key && chmod 600 /etc/artex/audit.key
mountpoint /mnt/artex-anchor && runuser -u artex -- test -w /mnt/artex-anchor && echo "hash luar OK"
```

Serahkan `audit.pub` kepada unit kepatuhan dan pengawas. Jangan pernah
menyalin `audit.key`.

## 5. Periksa sintaks

```bash
rm -f /etc/nginx/sites-enabled/default
ln -sf ../sites-available/artex /etc/nginx/sites-enabled/artex
nginx -t
nft -c -f /etc/artex/nftables-artex.conf && echo "nftables OK"
systemd-analyze verify /etc/systemd/system/artex-console.service /etc/systemd/system/oauth2-proxy.service
```

Lanjutkan hanya bila ketiganya tanpa galat.

## 6. Nyalakan

```bash
systemctl daemon-reload
systemctl enable --now oauth2-proxy artex-console
systemctl reload-or-restart nginx
systemctl --no-pager status oauth2-proxy artex-console nginx
```

oauth2-proxy menghubungi IdP saat start. Bila gagal, lihat
`journalctl -u oauth2-proxy -n 30`.

## 7. Uji terima

```bash
H=https://NAMA.HOST.ANDA        # CA internal: tambahkan --cacert ke curl
curl -s -o /dev/null -w '%{http_code}\n' $H/console                       # 302
curl -s -o /dev/null -w '%{http_code}\n' $H/api/state                     # 401
curl -s -o /dev/null -w '%{http_code}\n' -H 'X-Forwarded-User: x' \
     -H 'X-Forwarded-Groups: soc-admin' $H/api/state                      # 401: header palsu diabaikan
runuser -u nobody -- curl -s -m 5 http://127.0.0.1:8787/api/me; echo $?   # 7: koneksi ditolak
ss -ltn | grep -E ':(8787|4180) '                                         # hanya 127.0.0.1
```

Lalu dengan peramban, satu akun per baris:

| Akun | Harus terjadi |
|---|---|
| di luar keempat grup | ditolak (403) setelah login |
| `soc-pengawas` | Portal Pengawas terbuka; Konsol menampilkan "tidak memiliki akses" |
| `soc-analyst` | konsol terbuka; tidak ada tombol Setujui maupun STOP |
| `soc-lead` | dapat memutuskan approval; tidak ada STOP |
| `soc-admin` | tombol STOP ada dan berfungsi |

Terakhir, unduh *Ekspor audit*: nama approver harus berupa email orang yang
menekan tombol. Approval yang tidak diputus dalam 15 menit ditolak otomatis.

## 8. Pengoperasian

- **Keluar:** buka `https://NAMA.HOST.ANDA/oauth2/sign_out`. Ini menutup sesi
  konsol, bukan sesi di IdP.
- **Mencabut akses:** menghapus orang dari grup atau IdP baru terasa setelah
  sesinya habis, paling lama 1 jam (`cookie_expire`). Untuk memutus **semua**
  sesi seketika, ganti rahasia cookie:
  `head -c 32 /dev/urandom > /etc/oauth2-proxy/cookie-secret && systemctl restart oauth2-proxy`
- **Restart konsol = run baru, jejak audit yang sama.** Audit, temuan, dan STOP
  dari admin tetap ada di `/var/lib/artex/<engagement_id>/`. Setelah STOP,
  konsol menyala tetapi tidak menjalankan aksi apa pun sampai penanggung jawab
  mencabutnya dengan menambahkan `--release-stop "alasan"` untuk satu kali
  start; alasannya tercatat di audit. Server yang reboot juga memulai run baru;
  jalankan `systemctl disable artex-console` bila itu tidak diinginkan.
- **Konsol menolak menyala** bila jejak audit tidak lolos pemeriksaan. Perlakukan
  sebagai insiden: simpan foldernya sebagai bukti, jangan dihapus.
- **Log:** `/var/log/nginx/artex-access.log` mencatat pengguna per permintaan;
  login dan penolakan ada di `journalctl -u oauth2-proxy`. Dalam mode SSO,
  login **tidak** masuk ke `audit.jsonl`; approval dan STOP tetap masuk. Siapa
  yang membuka laporan dan mengunduh audit ada di
  `/var/lib/artex/<engagement_id>/access.jsonl`. Kirim ketiga log itu ke SIEM.
- **Rahasia proxy (opsional):** lapis kedua bila nftables gagal. Aktifkan
  `shared_secret_env` di `console_sso.yaml`, isi env itu lewat `EnvironmentFile`
  systemd, dan aktifkan baris `include` di nginx dengan rahasia yang sama.
- **Firewall:** aturan port loopback dimuat saat konsol start. Bila layanan
  `nftables` dimuat ulang sesudahnya, aturan bisa terhapus; periksa dengan
  `nft list table inet artex_web`, muat lagi dengan
  `nft -f /etc/artex/nftables-artex.conf`.
- **Situs publik tanpa login:** aktifkan dua baris *Opsional* di berkas nginx.
  Hanya landing dan aset statis yang terbuka.

## 9. Bila ada masalah

| Gejala | Penyebab yang biasa |
|---|---|
| `nginx -t`: *duplicate default server* | situs lain sudah memakai `default_server` di 443; hapus salah satunya |
| 502 di semua halaman | oauth2-proxy atau konsol mati; atau nginx tidak berjalan sebagai `www-data` sehingga ditolak nftables |
| 403 setelah login, padahal grupnya benar | klaim `groups` tidak ada di ID token, berawalan `/` (Keycloak), atau berupa Object ID (Entra) |
| 500 di `/oauth2/callback` | lihat `journalctl -u oauth2-proxy`: client secret salah, email belum terverifikasi, atau jam server meleset |
| Masuk, tetapi "tanpa peran" dan semua data 403 | nama grup ada di `allowed_groups` namun tidak di `group_role_map` |
| 403 saat Setujui / STOP | peran kurang; atau nama host di blok `map` nginx belum diganti |

## Yang dijaga konfigurasi ini

- Setiap location nginx butuh SSO kecuali dimatikan secara eksplisit.
- Header identitas dari klien selalu ditimpa; akun lokal lain di server tidak
  dapat menghubungi port konsol langsung.
- Peran dan pencatatan audit tetap di konsol; nginx tidak menambah hak apa pun.
- POST hanya diterima dari origin konsol sendiri.
- Kode otorisasi OIDC tidak tersimpan di log akses nginx.
