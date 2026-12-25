"""
Launch the ARTEX-INDONESIA web app for a running engagement: the public
site (/), the operator console (/console) and the supervisor portal
(/regulator) — one stdlib server, bound to 127.0.0.1.

  python examples/run_console.py                 # config/demo.yaml, dry-run
  python examples/run_console.py --config config/engagement.yaml
  python examples/run_console.py --config config/engagement.yaml --armed \
      --roe-pubkey roe_public.pem                # arm tools (needs nmap/nuclei)
      # needs a signed RoE: see examples/sign_roe.py

Then open http://127.0.0.1:8787/console — watch the asset graph fill,
approve or deny the pending ACTIVE_HIGH action, and see the purple-team
feed; http://127.0.0.1:8787/regulator verifies audit files and shows the
compliance checklist + report.

Everything is kept in workdir/<engagement_id>/ and continues after a restart:
the audit log, findings, and an admin's STOP. Sign the audit log with a key
kept OUTSIDE this repo, and store its latest hash off this server:

  PYTHONPATH=src python -m artex_id.audit_tool keygen --private ~/audit.key --public ~/audit.pub
  python examples/run_console.py --audit-key ~/audit.key --audit-anchor /mnt/worm/anchors.jsonl

The orchestrator runs in a background thread; it BLOCKS on any action that
needs approval until you decide it in the console. Press Ctrl+C to quit.
"""
from __future__ import annotations

import argparse
import getpass
import os
import secrets
import sys
import threading
import time
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import yaml  # noqa: E402

from artex_id import ArmingError, Orchestrator, RiskTier  # noqa: E402
from artex_id.audit import AuditIntegrityError  # noqa: E402
from artex_id.audit_anchor import FileAnchor, WebhookAnchor  # noqa: E402
from artex_id.audit_tool import load_audit_key  # noqa: E402
from artex_id.config_loader import load_roe, load_seed_hosts, load_sandbox  # noqa: E402
from artex_id.connectors import build_dispatcher  # noqa: E402
from artex_id.killswitch import KillSwitch  # noqa: E402
from artex_id.models import ActionRequest, Asset, AuditEvent  # noqa: E402
from artex_id.planner import RuleBasedPlanner  # noqa: E402
from artex_id.profiles import list_profiles, profile_path  # noqa: E402
from artex_id.roe_auth import load_signature  # noqa: E402
from artex_id.server import (  # noqa: E402
    AuthConfigError, Authenticator, WebApprovalGate, hash_password, is_loopback, serve,
)
from artex_id.signing import SigningError, load_public_key  # noqa: E402

# Written to STOP by Ctrl+C. Unlike an admin's STOP it does not outlive the run.
SHUTDOWN_REASON = "console shutdown"


class DemoPlanner(RuleBasedPlanner):
    """Rule-based planner plus ONE ACTIVE_HIGH proposal, so the approval
    queue is exercised live. The ACTIVE_HIGH action will block until a
    human decides it in the console."""

    def __init__(self):
        self._high_proposed = False

    def propose(self, roe, graph):
        proposals = []
        # Surface the approval-requiring action FIRST so the console shows a
        # pending approval before the auto-allowed recon dedups the target.
        if not self._high_proposed and graph.assets_of("service"):
            self._high_proposed = True
            svc = graph.assets_of("service")[0]
            proposals.append(ActionRequest(
                engagement_id=roe.engagement_id,
                tool="web_nuclei",
                target=f"http://{svc.identifier}",
                tier=RiskTier.ACTIVE_HIGH,
                rationale="Pengujian intrusif (ACTIVE_HIGH) — perlu persetujuan manusia.",
                params={"severity": "critical", "aggressive": True},
            ))
        proposals += super().propose(roe, graph)
        return proposals


def restore_stop(kill: KillSwitch, release_reason: str | None, record) -> None:
    """A STOP pressed by an admin survives a restart until it is released with
    a reason. The one written by Ctrl+C only ended that run, so it is cleared."""
    if not kill.engaged():
        return
    reason = kill.path.read_text().strip()
    if reason == SHUTDOWN_REASON:
        kill.reset()
    elif release_reason and release_reason.strip():
        record({"event": "killswitch_released", "was": reason, "reason": release_reason.strip()})
        kill.reset()


def lock_workdir(workdir: Path):
    """Allow one console per workdir: two writers would fork the audit chain."""
    fh = (workdir / ".lock").open("a")
    try:
        import fcntl
    except ImportError:          # Windows: no advisory lock available
        return fh
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        sys.exit(f"Konsol lain sedang memakai {workdir}.")
    return fh


def audit_settings(args) -> tuple:
    """(private key or None, anchors) from the command line."""
    key, anchors = None, []
    if args.audit_key:
        path = Path(args.audit_key).expanduser().resolve()
        if path.is_relative_to(ROOT):
            sys.exit("Kunci audit tidak boleh disimpan di dalam repo.")
        key = load_audit_key(path)
    if args.audit_anchor:
        path = Path(args.audit_anchor).expanduser().resolve()
        if not path.parent.is_dir():
            sys.exit(f"Folder hash luar tidak ada (belum di-mount?): {path.parent}")
        anchors.append(FileAnchor(path))
    if args.audit_anchor_url:
        anchors.append(WebhookAnchor(args.audit_anchor_url, os.environ.get("ARTEX_AUDIT_ANCHOR_TOKEN", "")))
    if anchors and key is None:
        sys.exit("--audit-anchor dan --audit-anchor-url membutuhkan --audit-key.")
    if args.armed and not (key and anchors):
        sys.exit("--armed membutuhkan --audit-key dan --audit-anchor (atau --audit-anchor-url).")
    return key, anchors


def demo_accounts(auth_cfg: dict) -> list[str]:
    """Give every account without a password a random one, for this run only.
    Returns the lines to show the operator."""
    shown = []
    for u in auth_cfg.get("users") or []:
        if not u.get("password_hash"):
            password = secrets.token_urlsafe(9)
            u["password_hash"] = hash_password(password)
            shown.append(f"{u['username']} / {password}   ({u['role']})")
    return shown


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=str(Path(__file__).resolve().parents[1] / "config" / "demo.yaml"))
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--armed", action="store_true", help="jalankan alat sungguhan (butuh nmap/nuclei)")
    ap.add_argument("--roe-sig", default=None, help="berkas tanda tangan RoE (bawaan: <config>.sig bila ada)")
    ap.add_argument("--roe-pubkey", default=None, help="kunci publik penandatangan RoE (PEM); wajib untuk --armed")
    ap.add_argument("--open", action="store_true", help="buka browser otomatis")
    ap.add_argument("--auth", default=None, help="path YAML berisi blok 'auth:' untuk aktifkan login+RBAC")
    ap.add_argument("--demo-accounts", action="store_true",
                    help="beri akun tanpa sandi di berkas --auth sandi acak sekali pakai (hanya lokal, dry-run)")
    ap.add_argument("--planner", choices=["demo", "llm"], default="demo",
                    help="demo=RuleBased+satu ACTIVE_HIGH; llm=AnthropicPlanner (butuh ANTHROPIC_API_KEY + model)")
    ap.add_argument("--llm-model", default=None, help="model untuk --planner llm (atau env ARTEX_LLM_MODEL)")
    ap.add_argument("--profile", default=None,
                    help="profil subsektor: " + ", ".join(sorted(list_profiles())))
    ap.add_argument("--workdir", default=str(ROOT / "workdir"),
                    help="folder tetap untuk audit, temuan, dan STOP (satu subfolder per engagement)")
    ap.add_argument("--audit-key", default=os.environ.get("ARTEX_AUDIT_KEY"),
                    help="kunci privat Ed25519 penanda tangan audit, di luar repo (atau env ARTEX_AUDIT_KEY)")
    ap.add_argument("--audit-anchor", default=None,
                    help="berkas hash terakhir di penyimpanan LUAR server ini, mis. mount WORM")
    ap.add_argument("--audit-anchor-url", default=None,
                    help="kirim hash terakhir ke URL https (token: env ARTEX_AUDIT_ANCHOR_TOKEN)")
    ap.add_argument("--release-stop", default=None, metavar="ALASAN",
                    help="cabut STOP dari admin; alasan dicatat di audit")
    args = ap.parse_args()
    if not args.auth and not is_loopback(args.host):
        sys.exit(f"--host {args.host} membutuhkan --auth: tanpa login, siapa pun di jaringan menjadi admin.")
    if args.demo_accounts and (not args.auth or args.armed or not is_loopback(args.host)):
        sys.exit("--demo-accounts hanya untuk --auth di komputer sendiri, tanpa --armed.")

    cfg_path = str(profile_path(args.profile)) if args.profile else args.config
    roe = load_roe(cfg_path)
    sandbox = load_sandbox(cfg_path)
    siem_cfg = (yaml.safe_load(Path(cfg_path).read_text()) or {}).get("siem")

    authenticator, accounts = None, []
    if args.auth:
        auth_cfg = (yaml.safe_load(Path(args.auth).read_text(encoding="utf-8")) or {}).get("auth") or {}
        if args.demo_accounts:
            accounts = demo_accounts(auth_cfg)
        try:
            authenticator = Authenticator(auth_cfg)
        except AuthConfigError as exc:
            sys.exit(f"Login: {exc}")

    if args.planner == "llm":
        from artex_id.llm import AnthropicPlanner
        planner = AnthropicPlanner(model=args.llm_model)
    else:
        planner = DemoPlanner()

    if not roe.engagement_id or Path(roe.engagement_id).name != roe.engagement_id or roe.engagement_id == "..":
        sys.exit("engagement_id tidak dapat dipakai sebagai nama folder.")
    workdir = Path(args.workdir).expanduser().resolve() / roe.engagement_id
    workdir.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock = lock_workdir(workdir)  # noqa: F841  held until exit
    try:
        audit_key, audit_anchors = audit_settings(args)
    except (SigningError, ValueError) as exc:
        sys.exit(f"Audit: {exc}")
    telemetry = build_dispatcher(siem_cfg, workdir)
    gate = WebApprovalGate(timeout=900)

    sig_path = Path(args.roe_sig or cfg_path + ".sig")
    try:
        roe_sig = load_signature(sig_path) if args.roe_sig or sig_path.exists() else None
        roe_key = load_public_key(args.roe_pubkey) if args.roe_pubkey else None
        orch = Orchestrator(roe=roe, workdir=workdir, planner=planner,
                            approval_gate=gate, armed=args.armed, telemetry=telemetry,
                            sandbox=sandbox, roe_signature=roe_sig, roe_public_key=roe_key,
                            audit_key=audit_key, audit_anchors=audit_anchors)
    except AuditIntegrityError as exc:
        sys.exit(f"Konsol tidak dijalankan: jejak audit yang ada tidak lolos pemeriksaan.\n  {exc}\n"
                 "Simpan folder itu sebagai bukti dan selidiki; jangan dihapus.")
    except (ArmingError, SigningError) as exc:
        for anchor in audit_anchors:         # deliver the arming_refused record
            anchor.close()
        sys.exit(f"[artex] {exc}")
    restore_stop(orch.kill, args.release_stop, lambda payload: orch.audit.record(AuditEvent(
        engagement_id=roe.engagement_id, kind="system", actor=f"os:{getpass.getuser()}", payload=payload)))

    for h in load_seed_hosts(cfg_path):
        orch.seed_host(h)

    # In dry-run the ACTIVE_LOW recon won't actually discover services, so
    # seed one service to make the graph + the ACTIVE_HIGH approval visible.
    if not args.armed:
        orch.graph.add_asset(Asset(kind="service", identifier="10.10.0.10:80",
                                   attributes={"service": "http", "banner": "nginx"}))

    def run_loop():
        time.sleep(1.0)
        try:
            orch.run(max_rounds=8)
        except Exception as exc:  # keep the console alive to inspect
            print(f"[orchestrator] stopped: {exc}")

    runner = threading.Thread(target=run_loop, daemon=True)
    runner.start()

    httpd = serve(orch, gate, host=args.host, port=args.port, authenticator=authenticator)
    url = f"http://{args.host}:{args.port}"
    print(f"\n  ARTEX-INDONESIA   ->  {url}/")
    print(f"  konsol operator   ->  {url}/console")
    print(f"  portal pengawas   ->  {url}/regulator")
    print(f"  workdir           ->  {workdir}")
    print(f"  mode              ->  {'ARMED' if args.armed else 'DRY-RUN'}")
    prot = orch.audit.protection()
    print(f"  audit             ->  {'kunci ' + prot['key_id'] if prot['signed'] else 'TANPA TANDA TANGAN (pakai --audit-key)'}"
          f" | hash luar: {'aktif' if prot['anchored'] else 'TIDAK ADA (pakai --audit-anchor)'}")
    if orch.kill.engaged():
        print("  STOP              ->  masih aktif dari run sebelumnya; cabut dengan --release-stop \"alasan\"")
    print(f"  tanda tangan RoE  ->  {orch.roe_signed[1]}")
    print(f"  auth              ->  {authenticator.mode if authenticator else 'none (local admin)'}")
    for line in accounts:
        print(f"    akun demo       ->  {line}")
    print(f"  planner           ->  {args.planner}")
    print(f"  profile           ->  {args.profile or '(demo.yaml)'}")
    print(f"  sandbox/twin      ->  {'ON (' + sandbox.cfg.provider + ')' if sandbox else 'off'}")
    print("  Ctrl+C untuk berhenti.\n")
    if args.open:
        webbrowser.open(url + "/console")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n  shutting down…")
        if not orch.kill.engaged():          # never overwrite an admin's STOP
            orch.kill.engage(SHUTDOWN_REASON)
        gate.cancel_all()
        runner.join(timeout=10)              # let it record how the run ended
        httpd.server_close()
        orch.audit.close()


if __name__ == "__main__":
    main()
