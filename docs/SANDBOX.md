# Sandbox / Digital Twin — isolasi uji berisiko

Uji tier berisiko (ACTIVE_HIGH ke atas) **tidak pernah** menyentuh sistem FSI
produksi. Mereka dialihkan ke **digital twin** — replika di jaringan privat
tanpa rute ke produksi — dan control plane **menolak** uji berisiko bila tak
ada twin.

## Jaminan (ditegakkan policy + orchestrator bersama)

1. Aksi di/di atas `require_twin_at_tier` **tanpa** twin → **PolicyEngine
   DENY** (bukan sekadar "minta approval").
2. Aksi dengan twin → **Orchestrator menulis ulang target ke twin SEBELUM
   eksekusi**, lalu **membuktikan** target yang dieksekusi adalah twin
   (`is_twin_target`), dan mencatat **original + twin** ke audit chain.

Hasilnya: aksi berisiko hanya bisa berjalan di twin terisolasi, atau tidak
sama sekali. Terbukti di uji: `nmap` ACTIVE_HIGH untuk `203.0.113.10`
dieksekusi terhadap `10.200.0.10` (twin), dan target tanpa twin ditolak.

## Konfigurasi (`sandbox:` di engagement.yaml)

```yaml
sandbox:
  enabled: true
  require_twin_at_tier: "ACTIVE_HIGH"      # ambang tier yang wajib twin
  provider: "docker-compose"               # null | docker-compose
  compose_file: "deploy/twin-compose.example.yml"
  twin_scope: ["10.200.10.0/24"]           # ruang alamat twin (harus di scope allow)
  net_mappings:
    - { prod_cidr: "10.0.0.0/24", twin_cidr: "10.200.10.0/24" }   # offset dipertahankan
  host_mappings:
    - { prod: "203.0.113.10", twin: "10.200.10.10" }              # pemetaan eksplisit
  isolation_note: "Twin tanpa rute ke produksi."
```

Loader `config_loader.load_sandbox()` menolak jika `enabled` tapi `twin_scope`
kosong atau tak ada pemetaan — twin tanpa ruang alamat/pemetaan tak berarti.

## Provider twin
- **null** (`NullTwinProvider`) — mapping-only; tak menyalakan apa pun.
  Untuk dry-run/uji, atau bila twin dikelola di luar (VPC/namespace).
- **docker-compose** (`DockerComposeTwinProvider`) — `docker compose up/down/ps`
  atas `deploy/twin-compose.example.yml`, yang mendefinisikan network
  `internal: true` (**tanpa gateway** ke host/produksi/internet). Provider
  tidak pernah melonggarkan isolasi itu.

## Interaksi dengan deny-list
Scope diperiksa **sebelum** sandbox. Jadi host core produksi yang ada di
deny-list tetap ditolak mutlak — twin **tidak** membuka akses ke produksi.
Untuk menguji core, arahkan langsung ke alamat **twin** (ada di scope allow),
atau gunakan `net_mappings` sebagai jaring pengaman. Ini defense-in-depth:
deny-list absolut, twin adalah aset terpisah yang diizinkan.

## Catatan data (PDP)
Twin dimuat **data sintetis**, bukan PII/produksi nyata. Lihat profil
subsektor untuk contoh.
