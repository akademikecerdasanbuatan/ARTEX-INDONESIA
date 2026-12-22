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

The orchestrator runs in a background thread; it BLOCKS on any action that
needs approval until you decide it in the console. Press Ctrl+C to quit.
"""
from __future__ import annotations

import argparse
import sys
import tempfile
import threading
import time
import webbrowser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import yaml  # noqa: E402

from artex_id import ArmingError, Orchestrator, RiskTier  # noqa: E402
from artex_id.config_loader import load_roe, load_seed_hosts, load_sandbox  # noqa: E402
from artex_id.connectors import build_dispatcher  # noqa: E402
from artex_id.models import ActionRequest, Asset  # noqa: E402
from artex_id.planner import RuleBasedPlanner  # noqa: E402
from artex_id.profiles import list_profiles, profile_path  # noqa: E402
from artex_id.roe_auth import load_signature  # noqa: E402
from artex_id.server import Authenticator, WebApprovalGate, serve  # noqa: E402
from artex_id.signing import SigningError, load_public_key  # noqa: E402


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
    ap.add_argument("--planner", choices=["demo", "llm"], default="demo",
                    help="demo=RuleBased+satu ACTIVE_HIGH; llm=AnthropicPlanner (butuh ANTHROPIC_API_KEY + model)")
    ap.add_argument("--llm-model", default=None, help="model untuk --planner llm (atau env ARTEX_LLM_MODEL)")
    ap.add_argument("--profile", default=None,
                    help="profil subsektor: " + ", ".join(sorted(list_profiles())))
    args = ap.parse_args()

    cfg_path = str(profile_path(args.profile)) if args.profile else args.config
    roe = load_roe(cfg_path)
    sandbox = load_sandbox(cfg_path)
    siem_cfg = (yaml.safe_load(Path(cfg_path).read_text()) or {}).get("siem")

    authenticator = None
    if args.auth:
        auth_cfg = (yaml.safe_load(Path(args.auth).read_text()) or {}).get("auth")
        authenticator = Authenticator(auth_cfg)

    if args.planner == "llm":
        from artex_id.llm import AnthropicPlanner
        planner = AnthropicPlanner(model=args.llm_model)
    else:
        planner = DemoPlanner()

    workdir = Path(tempfile.mkdtemp(prefix="artexid_console_"))
    telemetry = build_dispatcher(siem_cfg, workdir)
    gate = WebApprovalGate(timeout=900)

    sig_path = Path(args.roe_sig or cfg_path + ".sig")
    try:
        roe_sig = load_signature(sig_path) if args.roe_sig or sig_path.exists() else None
        roe_key = load_public_key(args.roe_pubkey) if args.roe_pubkey else None
        orch = Orchestrator(roe=roe, workdir=workdir, planner=planner,
                            approval_gate=gate, armed=args.armed, telemetry=telemetry,
                            sandbox=sandbox, roe_signature=roe_sig, roe_public_key=roe_key)
    except (ArmingError, SigningError) as exc:
        sys.exit(f"[artex] {exc}")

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

    threading.Thread(target=run_loop, daemon=True).start()

    httpd = serve(orch, gate, host=args.host, port=args.port, authenticator=authenticator)
    url = f"http://{args.host}:{args.port}"
    print(f"\n  ARTEX-INDONESIA   ->  {url}/")
    print(f"  konsol operator   ->  {url}/console")
    print(f"  portal pengawas   ->  {url}/regulator")
    print(f"  workdir           ->  {workdir}")
    print(f"  mode              ->  {'ARMED' if args.armed else 'DRY-RUN'}")
    print(f"  tanda tangan RoE  ->  {orch.roe_signed[1]}")
    print(f"  auth              ->  {authenticator.mode if authenticator else 'none (local admin)'}")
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
        orch.kill.engage("console shutdown")
        gate.cancel_all()
        httpd.shutdown()


if __name__ == "__main__":
    main()
