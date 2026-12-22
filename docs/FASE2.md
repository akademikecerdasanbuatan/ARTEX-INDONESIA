# Fase 2 — Konsol, SIEM/SOAR, YAML

Menambah tiga kapabilitas **tanpa melemahkan** empat gate inti (scope,
policy, approval, audit). Semua aksi tetap melewati pipeline Orchestrator.

## 1. YAML loader (`config_loader.py`)

`load_roe(path)` memetakan `engagement.yaml` → `RulesOfEngagement`, dan
`load_seed_hosts(path)` membaca daftar `seed_hosts`.

Sifat **ketat** (fail-closed): menolak jika field otorisasi
(`engagement_id`, `authorized_by`, `authorization_ref`, dll) kosong, jika
`scope_rules` kosong atau tak punya satupun aturan `allow`, atau jika nama
tier tidak valid. `max_auto_tier` di atas `ACTIVE_LOW` memicu peringatan.
Alasan: RoE permisif karena salah ketik adalah jalan menuju menyentuh aset
yang tak diotorisasi.

```python
from artex_id.config_loader import load_roe
roe = load_roe("config/engagement.yaml")
```

## 2. SIEM/SOAR — purple-team feed

`telemetry.PurpleEvent` adalah skema kecil & vendor-neutral. Setiap keputusan,
approval, dan aksi diemit dengan `correlation_id = action_id`, sehingga blue
team dapat **men-join** aksi tersimulasi dengan alert SIEM — mengubah run
ofensif-terotorisasi menjadi *pengukuran coverage deteksi*.

Sink (`connectors/`):

| Sink | Kelas | Output |
|---|---|---|
| JSONL (default) | `JsonlSink` | `<workdir>/purple_feed.jsonl` |
| CEF | `CefSink` | baris CEF (ArcSight/QRadar/Splunk) |
| Webhook (default OFF) | `WebhookSink` | POST ke HEC/SOAR intake milik LJK |

`SiemDispatcher` menelan error sink: ekspor yang rusak **tidak** boleh
menghentikan uji atau meng-crash gate. Dikonfigurasi dari blok `siem:` di
`engagement.yaml` lewat `build_dispatcher()`.

CEF memetakan tier → severity (PASSIVE 2 … EXPLOIT 9, DESTRUCTIVE 10) agar
aturan korelasi blue team dapat memprioritaskan.

> Webhook bersifat **satu arah**: hanya mengekspor telemetri. Ia tidak pernah
> menarik atau menjalankan apa pun yang dikembalikan endpoint.

## 3. Konsol web yang dapat diperiksa (`server/`)

Backend `http.server` (tanpa dependensi) + SPA vanilla-JS. Bind
`127.0.0.1:8787` — konsol operator, bukan layanan jaringan.

**API**

| Metode & route | Fungsi |
|---|---|
| `GET /api/state` | meta engagement, armed, hitungan, status audit, kill switch |
| `GET /api/graph` | node aset + edge host→service + exploration attempts |
| `GET /api/approvals` | aksi menunggu persetujuan |
| `GET /api/audit?limit=N` | event audit terbaru |
| `GET /api/findings` | temuan (confirmed vs hypothesis) |
| `GET /api/telemetry?limit=N` | purple-team feed terbaru |
| `POST /api/approvals/decide` | `{approval_id, approver, granted, note}` |
| `POST /api/control/stop` | aktifkan kill switch |

Read-only kecuali dua POST, keduanya kontrol keselamatan.

**Human-on-path yang nyata.** `WebApprovalGate.request()` memarkir aksi dan
**memblokir** thread worker sampai operator bernama memutuskan di konsol,
atau timeout habis. Default saat timeout / kill switch = **TOLAK** (arah
aman). Tidak ada "approve all"; agen tak bisa menyetujui atas nama manusia.

**Jalankan**

```bash
python3 examples/run_console.py            # demo lab, dry-run
python3 examples/run_console.py --armed --config config/engagement.yaml --roe-pubkey roe_public.pem  # alat nyata; RoE harus bertanda tangan
python3 examples/run_console.py --config config/engagement.yaml --port 9000
```

Orchestrator berjalan di thread latar; demo sengaja mengajukan satu aksi
`ACTIVE_HIGH` agar antrean approval teruji live. `touch <workdir>/STOP` atau
tombol STOP menghentikan seketika.

## Catatan keamanan Fase 2
- Konsol default localhost; bila perlu akses jarak jauh, taruh di balik
  reverse proxy ber-auth milik LJK — jangan ekspos langsung.
- Token webhook dari secret manager/env, bukan di YAML.
- Audit chain tetap sumber kebenaran; `GET /api/state.audit_ok` harus VALID
  sebelum laporan diterbitkan.
