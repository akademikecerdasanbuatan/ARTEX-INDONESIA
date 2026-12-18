"""
End-to-end DRY-RUN demo of the ARTEX-ID control plane.

It runs entirely offline: no packets leave the machine. It shows the full
pipeline — RoE, scope default-deny, policy decisions, the planner loop, the
audit chain — against a fake in-scope lab host, plus an out-of-scope host
that is correctly refused.

Run:  python examples/run_demo.py
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from artex_id import Orchestrator, RulesOfEngagement, ScopeRule, RiskTier  # noqa: E402
from artex_id.audit import AuditLog  # noqa: E402
from artex_id.evidence import EvidenceStore  # noqa: E402
from artex_id.models import (  # noqa: E402
    ActionRequest, Asset, Confidence, Finding, FindingStatus,
)
from artex_id.report import build_markdown  # noqa: E402


def main() -> None:
    workdir = Path(tempfile.mkdtemp(prefix="artexid_demo_"))

    roe = RulesOfEngagement(
        engagement_id="ENG-DEMO-001",
        client_name="Bank Lab (contoh)",
        authorized_by="Kepala Divisi Keamanan Informasi",
        authorization_ref="ST/2026/12/019",
        valid_from="2026-01-01T00:00:00+00:00",
        valid_until="2027-01-01T00:00:00+00:00",
        scope_rules=[
            ScopeRule(kind="cidr", pattern="10.10.0.0/24", allow=True, note="lab segment"),
            ScopeRule(kind="domain", pattern="lab.bank.example", allow=True),
            ScopeRule(kind="host", pattern="10.10.0.254", allow=False, note="core switch - do not touch"),
        ],
        # Everything intrusive needs a human; exploit/destructive never auto.
        max_auto_tier=RiskTier.ACTIVE_LOW,
    )

    orch = Orchestrator(roe=roe, workdir=workdir, armed=False)  # DRY-RUN

    # Seed authorized hosts.
    orch.seed_host("10.10.0.10")       # in scope
    orch.seed_host("10.10.0.254")      # in scope by CIDR but denied by host rule
    orch.seed_host("192.168.1.5")      # OUT of scope entirely

    print(f"workdir: {workdir}\n")
    print("=== running orchestrator (dry-run) ===")
    orch.run(max_rounds=3)

    # Simulate a worker having discovered an HTTP service, then a human
    # validating a hypothesis by hand (the responsible path for impact).
    orch.graph.add_asset(Asset(kind="service", identifier="10.10.0.10:80",
                               attributes={"service": "http", "banner": "nginx"}))
    orch.run(max_rounds=2)

    # A human records a CONFIRMED finding through the evidence store.
    orch.evidence.add(Finding(
        engagement_id=roe.engagement_id,
        title="Session cookie tanpa atribut Secure/HttpOnly",
        asset_identifier="10.10.0.10:80",
        status=FindingStatus.CONFIRMED,
        confidence=Confidence.HIGH,
        severity="medium",
        cwe="CWE-1004",
        preconditions="Akses jaringan ke aplikasi web lab",
        impact="Cookie sesi dapat terekspos / dicuri via XSS atau sniffing.",
        remediation="Set atribut Secure, HttpOnly, dan SameSite pada cookie sesi.",
    ))

    print("\n=== graph summary ===")
    print(orch.graph.summary())

    ok, msg = orch.audit.verify()
    print(f"\n=== audit chain: {msg} ({'OK' if ok else 'FAIL'}) ===")

    print("\n=== decisions recorded ===")
    import json
    for line in (workdir / "audit.jsonl").read_text().splitlines():
        ev = json.loads(line)
        if ev["kind"] == "decision":
            p = ev["payload"]
            print(f"  {p['tool']:12} {p['target']:18} {p['tier']:11} -> {p['decision']}  ({p['reason']})")

    print("\n=== report ===\n")
    print(build_markdown(roe, orch.evidence, orch.audit))


if __name__ == "__main__":
    main()
