# Fase 5 — Pengerasan: autentikasi antar-agen & regresi guardrail

## A. Autentikasi antar-agen (`artex_id.agentauth`)

Guardrail G-E (survei 2026): autentikasi pesan + trust berbasis peran antar
agen. Setiap `ActionRequest` yang menyeberang batas kepercayaan membawa
envelope HMAC yang ditandatangani agen asalnya. Orchestrator memverifikasi
terhadap registry kunci agen tepercaya sebelum pipeline control-plane
melihatnya.

**Trust = terdaftar di `AgentRegistry` dengan sebuah peran.** Komponen jahat
tanpa kunci terdaftar tidak bisa menghasilkan envelope valid, sehingga
proposalnya dibuang lebih awal.

Envelope: `{agent_id, nonce, ts, sig}`.
- `sig` = HMAC-SHA256 atas konten kanonik ActionRequest (tanpa `auth_envelope`).
- **Anti-replay**: nonce sekali pakai (cache ber-TTL) + jendela timestamp (default 300 dtk).
- **Role-based trust**: hanya agen berperan `planner` yang boleh mengajukan `ActionRequest`.

Pakai:
```python
from artex_id import (AgentIdentity, AgentRegistry, AgentAuthenticator,
                      MessageSigner, SignedPlanner, RuleBasedPlanner, new_key, Orchestrator)
reg = AgentRegistry(); key = new_key()
reg.register(AgentIdentity("planner-1", "planner", key))      # kunci dari secret manager
authn = AgentAuthenticator(reg)
planner = SignedPlanner(RuleBasedPlanner(), MessageSigner(AgentIdentity("planner-1","planner",key)))
orch = Orchestrator(roe=roe, workdir=wd, planner=planner, agent_auth=authn)
```
Opt-in: tanpa `agent_auth`, orchestrator memakai kepercayaan in-process
(perilaku Fase 1–4). Verifikasi gagal → audit `decision/deny` aktor
`agent-auth` + telemetry + aksi dibuang. Penolakan ini tidak dihitung
sebagai percobaan, jadi pesan palsu tidak bisa membuat uji sah terlewat.

Terkunci di uji: envelope valid lolos; replay, tamper, agen tak terdaftar,
peran worker, dan tanpa envelope semuanya ditolak; orchestrator membuang
proposal tak tertandatangani dan memproses yang tertandatangani.

## B. Test suite regresi (`tests/`, pytest)

Mengunci **semua** perilaku yang sebelumnya diuji manual, agar perubahan
berikutnya tidak diam-diam melemahkan sebuah gate. Jalankan:

```bash
pip install pytest pyyaml cryptography
python3 -m pytest            # semua tes harus hijau
```

Cakupan:

| Berkas | Mengunci |
|---|---|
| `test_scope.py` | default-deny, deny-wins, cidr/host/domain/url, assert |
| `test_policy.py` | auto-allow ≤ tier, forbidden deny, excluded method, injeksi→approval, tainted→approval, otorisasi kedaluwarsa→deny |
| `test_audit_evidence.py` | hash-chain utuh, **deteksi tamper**, pisah confirmed/hypothesis + reload |
| `test_audit_tamper.py` | ubah/hapus/tukar/sisip/potong → terdeteksi, kunci lain, hash luar, tulis serentak, **audit & STOP bertahan setelah konsol restart** |
| `test_orchestrator.py` | dry-run, scope-deny tercatat, kill switch, dedup, **twin redirect tak menyentuh prod**, risky tanpa twin→deny |
| `test_config_profiles.py` | demo + 5 profil load, perbankan deny-list, loader fail-closed (otorisasi kosong / tanpa allow / tier salah) |
| `test_llm_guardrails.py` | benign accept; exploit/out-of-scope/non-allowlist/injeksi reject; non-JSON fail-closed; observasi tainted→approval |
| `test_sandbox.py` | ambang twin, pemetaan host/url/net-offset, is_twin_target, provider null terisolasi |
| `test_console_auth.py` | hash password, RBAC rank, login/sesi, cookie dipalsukan, proxy-header grup→peran |
| `test_agentauth.py` | envelope valid/replay/tamper/tak-terdaftar/peran/tanpa-envelope + integrasi orchestrator |

> Catatan: suite ini menangkap satu bug nyata saat ditulis — EvidenceStore
> dulu menserialisasi enum via `str()` sehingga gagal di-reload; kini
> diperbaiki (serialisasi `.value`). Itulah guna regresi.

CI contoh (GitHub Actions):
```yaml
- run: pip install pytest pyyaml cryptography
- run: python -m pytest -q
```
