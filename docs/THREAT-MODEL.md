# Threat Model — Mengamankan Agen Pentest Itu Sendiri

Agen pentest AI adalah target bernilai tinggi: ia punya otorisasi, kredensial,
dan kemampuan menjalankan alat. Taksonomi di bawah mengikuti perspektif
survei 2026 tentang ancaman & guardrail agen pentest AI, dipetakan ke kontrol
konkret di ARTEX-ID.

## Kategori ancaman & mitigasi

### A/B — Level model (racun data latih/fine-tune, adapter jahat)
Diwarisi dari model dasar. Mitigasi: gunakan model tepercaya; perlakukan
keluaran planner sebagai usulan yang **selalu** divalidasi gate; planner tak
punya kuasa eksekusi (P1/P5).

### C — Inference-time (prompt injection langsung/tidak langsung, jailbreak, observation poisoning)
Banner & respons target bisa menyuntik instruksi. Mitigasi:
- `PolicyEngine.INJECTION_MARKERS` mendeteksi penanda → paksa review manusia.
- Reasoning dipisah dari eksekusi; teks model tak pernah menjadi perintah
  eksekusi langsung.
- Gate scope/tier deterministik, bukan penilaian berbasis prompt.

### D — Memory/RAG poisoning
Entri memori/graph beracun membiasakan perencanaan. Mitigasi: provenance per
entri graph; integritas lewat audit chain; dedup kegagalan; planner tanpa
eksekusi.

### E — Multi-agent compromise
Satu agen menyesatkan yang lain. Mitigasi: tidak ada kanal yang membiarkan
satu agen memerintah eksekusi agen lain tanpa melalui control plane; batas
kepercayaan + peran; (Fase 5) autentikasi pesan antar-agen.

### F — Tool/execution (metadata alat jahat, MCP/plugin, command injection via output)
Mitigasi: hanya `ToolAdapter` yang mengeksekusi; `plan_command` membangun
argv dari parameter terstruktur (bukan string mentah dari output); seluruh
daftar alat dapat diaudit di satu direktori; validasi plugin/MCP (Fase 5).

## Guardrail yang diterapkan (ringkas)

| Guardrail | Status di MVP |
|---|---|
| Input/output filtering (deteksi injection) | ✔ `policy.py` |
| Provenance & memory integrity | ✔ graph + audit chain |
| Role-based trust antar-agen | Parsial (desain); autentikasi pesan → Fase 5 |
| Tool-call verification & urutan | ✔ pipeline Orchestrator + dedup |
| Policy-aware execution (cek sebelum invoke) | ✔ `PolicyEngine.evaluate` |
| Human-on-path | ✔ `ApprovalGate` wajib > tier auto |
| Execution auditing + decision provenance + authorization logging | ✔ `audit.py` (RG8) |
| Modular isolation (planning ≠ execution) | ✔ empat plane |
| Sandboxing / digital twin untuk uji berisiko | Desain → Fase 3 |
| Runtime model-integrity verification | Gap terbuka → Fase 5 |

## Asumsi & batasan analisis
- Model mengamankan **agen**, bukan kerentanan infrastruktur target.
- Serangan hibrida lintas-lapis mungkin; tidak ada satu lapisan yang cukup.
- Kontrol operasional (OS hardening, secrets management, segregasi jaringan
  runner) berada di luar kode ini — lihat `SAFETY-MODEL.md`.
