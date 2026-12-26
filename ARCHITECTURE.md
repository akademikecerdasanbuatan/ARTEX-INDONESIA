# ARTEX-INDONESIA (ARTEX-ID) — Arsitektur dalam satu halaman

Platform orkestrasi pengujian penetrasi berbantuan agen AI untuk sektor jasa
keuangan Indonesia, dengan izin tertulis dan keputusan di tangan manusia. Posisi desain: **orchestration, not
autonomy** — model menalar & mengusulkan; hanya control plane deterministik +
manusia yang memutuskan eksekusi. Control plane **tidak memuat kode
eksploitasi**.

## Empat bidang (plane) — niat mengalir ke bawah, fakta ke atas

```
REASONING  Planner (RuleBased | GuardedLLM*) ── menghasilkan ActionRequest
(untrusted,  guardrail anti-injection*, auth antar-agen**
 tanpa eksekusi)                 │  intent (+ envelope HMAC**)
                                 ▼
CONTROL    1 agent-auth**  2 kill switch  3 dedup  4 scope (default-deny)
(determin., 5 policy (tier/window/metode/injeksi/taint, sandbox***)
 tanpa LLM) 6 approval (manusia; RBAC pada konsol*)  → audit hash-chain
                                 │  hanya aksi yang lolos gate
                                 ▼
EXECUTION  ToolAdapter (recon_nmap, web_nuclei, manual) — dry-run default
           sandbox: aksi berisiko ditulis ulang prod→twin terisolasi***
                                 │  hasil + aset + bukti
                                 ▼
EVIDENCE   KnowledgeGraph · EvidenceStore (confirmed≠hypothesis) · Report
& CONSOLE  Konsol web* (graph live, antrean approval) · SIEM/SOAR feed*
           Situs publik + Portal Pengawas (verifikasi audit, checklist)†
```
\* Fase 2/3  ·  ** Fase 5  ·  *** Fase 4  ·  † v0.6 web app

## Pipeline tiap aksi (orchestrator)
`agent-auth** → kill switch → dedup → scope → policy → approval → (twin
redirect***) → ToolAdapter` — lalu tulis ke graph, evidence, audit. Planner
tak pernah memanggil execution langsung.

## Invarian keamanan (dikunci oleh `tests/`)
1. **Default-deny scope**; deny-list absolut, diperiksa sebelum sandbox.
2. **Tier**: hanya ≤ `max_auto_tier` auto; sisanya butuh manusia; DESTRUCTIVE
   dilarang. EXPLOIT ke atas selalu butuh manusia, berapa pun `max_auto_tier`.
   Tier yang berlaku = tertinggi antara klaim pengusul dan tier adapter.
3. **Risky → twin**: aksi ≥ ACTIVE_HIGH ditolak terhadap produksi; hanya
   berjalan di twin terisolasi (terbukti: nmap diarahkan ke twin, bukan prod).
4. **LLM dibatasi oleh konstruksi**: output non-JSON fail-closed; tool
   non-exploit saja; tier di-cap; out-of-scope/injeksi dibuang; observasi
   tainted → approval. Model terkompromikan pun tak bisa memicu aksi tak aman.
5. **Manusia di jalur**: approval wajib > tier auto; approver = identitas
   terautentikasi (RBAC viewer<approver<admin).
6. **Auth antar-agen**: hanya `planner` terdaftar boleh mengajukan aksi;
   anti-replay; tamper terdeteksi.
7. **Arming terkunci**: `armed=True` ditolak tanpa RoE bertanda tangan
   Ed25519 yang sah atau bila checklist kepatuhan berstatus gagal. RoE yang
   berubah di tengah run menghentikan run.
8. **Audit hash-chain bertanda tangan**: setiap keputusan/aksi tercatat;
   perubahan terdeteksi lewat tanda tangan Ed25519, pemotongan lewat hash di
   luar server (`docs/JEJAK-AUDIT.md`). Tanpa kunci, hanya rantai hash.

## Peta komponen → berkas
| Lapis | Berkas |
|---|---|
| Model & RoE | `models.py`, `config_loader.py` |
| Gate | `scope.py` · `policy.py` · `approval.py` · `agentauth.py`** |
| Jejak & bukti | `audit.py` · `audit_anchor.py` · `audit_tool.py` · `signing.py` · `evidence.py` · `graph.py` · `report.py` |
| Reasoning | `planner.py` · `llm/`* |
| Eksekusi | `workers/` · `sandbox.py`*** |
| Integrasi | `connectors/`* (SIEM/SOAR) · `server/`* (situs, konsol, portal pengawas, auth) |
| Kepatuhan | `compliance.py`† (checklist RoE untuk pengawas) |
| Profil | `profiles.py`, `config/profiles/`*** |

## Kepatuhan (ringkas)
POJK 11/2022 + SEOJK 29/2022 (VAPT + skenario, perbankan), POJK 3/2024 &
pedoman ITSK/LPBBTI 2024 (fintech), ketentuan BI sistem pembayaran, sektor
pasar modal & asuransi, BSSN (IIKV), UU 27/2022 (PDP). Detail:
`docs/COMPLIANCE-MAPPING.md`.

## Mulai
```bash
python3 examples/run_demo.py                 # Fase 1, offline dry-run
python3 examples/run_console.py --profile perbankan   # konsol + twin
python3 -m pytest                            # suite regresi
```
Baca urut: `docs/BLUEPRINT.md` → `SAFETY-MODEL.md` → `FASE2..5.md`.
Riwayat versi: `CHANGELOG.md`.
