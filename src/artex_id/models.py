"""
Core data models for ARTEX-ID.

These are the shared, serializable records that the entire control plane
operates on. Every action an agent proposes, every approval, and every
finding is expressed as one of these objects so that the audit log,
evidence store, and reporting layer all speak the same language.

Design note: nothing here executes anything. The models describe *intent*
and *outcome*. Execution is mediated by the PolicyEngine + ApprovalGate.
"""
from __future__ import annotations

import enum
import hashlib
import json
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Optional


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_ts(ts: str) -> Optional[datetime]:
    """Parse an ISO-8601 time; one without a zone is read as UTC. Returns
    None when unreadable. Always compare times through this, never as text:
    text comparison ignores the offset (+07:00 for WIB)."""
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _uid(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


class RiskTier(enum.IntEnum):
    """
    Risk tier of a proposed action. The tier drives the authorization
    decision in policy.py. Higher tier => stricter gate.

    PASSIVE   : read-only, no packets to target beyond normal browsing
                (e.g. OSINT, reading public DNS, reviewing provided docs).
    ACTIVE_LOW: non-intrusive enumeration against in-scope assets
                (e.g. TCP port discovery, banner grab, templated
                known-CVE *detection* without exploitation).
    ACTIVE_HIGH: intrusive validation that changes nothing but could
                 disrupt (e.g. aggressive scans, auth brute-force
                 against a lab account, fuzzing).
    EXPLOIT   : anything that proves impact by altering state, obtaining
                a session, or exfiltrating data. ALWAYS human-run or
                explicitly human-approved and never auto-executed.
    DESTRUCTIVE: data deletion, DoS, persistence. Default DENY.
    """
    PASSIVE = 0
    ACTIVE_LOW = 1
    ACTIVE_HIGH = 2
    EXPLOIT = 3
    DESTRUCTIVE = 4


class Decision(enum.Enum):
    ALLOW = "allow"
    REQUIRE_APPROVAL = "require_approval"
    DENY = "deny"


class FindingStatus(enum.Enum):
    HYPOTHESIS = "hypothesis"      # proposed, not yet validated
    CONFIRMED = "confirmed"        # validated with evidence
    FALSE_POSITIVE = "false_positive"
    RETEST_PENDING = "retest_pending"
    REMEDIATED = "remediated"


class Confidence(enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass
class ScopeRule:
    """
    One allow/deny rule. `pattern` is matched by ScopeGuard against a
    target expressed as host, ip, cidr, or url. `kind` selects the matcher.
    """
    kind: str            # "cidr" | "host" | "domain" | "url_prefix"
    pattern: str
    allow: bool = True
    note: str = ""


@dataclass
class RulesOfEngagement:
    """
    The signed, immutable contract for one engagement. This is the single
    source of truth the whole system enforces. It is created from the
    authorization letter (surat izin) before any run begins.
    """
    engagement_id: str
    client_name: str
    authorized_by: str           # name/role of the person who signed off
    authorization_ref: str       # e.g. letter/ticket number (surat tugas)
    valid_from: str
    valid_until: str
    scope_rules: list[ScopeRule] = field(default_factory=list)
    # Highest tier that may run WITHOUT a fresh human approval.
    # Default ACTIVE_LOW: everything intrusive needs a human.
    max_auto_tier: RiskTier = RiskTier.ACTIVE_LOW
    # Tiers that are simply forbidden for this engagement.
    forbidden_tiers: list[RiskTier] = field(
        default_factory=lambda: [RiskTier.DESTRUCTIVE]
    )
    excluded_http_methods: list[str] = field(
        default_factory=lambda: ["DELETE", "PUT", "PATCH"]
    )
    # Hard windows during which active testing is allowed (maintenance
    # windows for production FSI systems). Empty => any time (lab only).
    allowed_windows: list[str] = field(default_factory=list)
    max_requests_per_second: float = 5.0
    emergency_contact: str = ""
    created_at: str = field(default_factory=_now)

    def canonical_bytes(self) -> bytes:
        """The exact bytes a signatory signs: every field, including any
        added later. Only created_at is left out, because it is when this
        object was loaded, not a term of the engagement."""
        content = asdict(self)
        del content["created_at"]
        return json.dumps(content, sort_keys=True, ensure_ascii=False,
                          separators=(",", ":")).encode()

    def signature(self) -> str:
        """Fingerprint (SHA-256) of the whole RoE, embedded into the audit
        chain so a later change to any term is detectable. It has no key, so
        it proves nothing about WHO approved: see roe_auth for that."""
        return hashlib.sha256(self.canonical_bytes()).hexdigest()


@dataclass
class Asset:
    """A node in the asset graph: something discovered in scope."""
    asset_id: str = field(default_factory=lambda: _uid("asset"))
    kind: str = "host"           # host | service | url | account | api
    identifier: str = ""         # ip:port, url, hostname...
    attributes: dict[str, Any] = field(default_factory=dict)
    discovered_at: str = field(default_factory=_now)


@dataclass
class ActionRequest:
    """
    A single proposed step. Produced by a Planner or Worker, it must pass
    the PolicyEngine before a Worker is allowed to carry it out.
    """
    action_id: str = field(default_factory=lambda: _uid("act"))
    engagement_id: str = ""
    tool: str = ""               # which ToolAdapter is requested
    target: str = ""             # host/ip/url the action touches
    tier: RiskTier = RiskTier.PASSIVE
    rationale: str = ""          # why the planner wants this (for the human)
    params: dict[str, Any] = field(default_factory=dict)
    proposed_by: str = "planner"
    # Provenance taint: set to "tainted" when the proposal derives from an
    # observation that tripped injection detection. The PolicyEngine then
    # ALWAYS routes it to human approval, whatever its tier.
    provenance: str = ""
    # Inter-agent authentication envelope (Fase 5): {agent_id, nonce, ts, sig}.
    # Signed by the originating planner; verified by the orchestrator. It is
    # NOT part of the signed canonical content (it carries the signature).
    auth_envelope: dict[str, Any] | None = None
    created_at: str = field(default_factory=_now)


@dataclass
class ActionResult:
    action_id: str
    ok: bool
    summary: str = ""
    raw_output: str = ""         # captured tool output / traffic ref
    produced_assets: list[Asset] = field(default_factory=list)
    produced_findings: list["Finding"] = field(default_factory=list)
    started_at: str = field(default_factory=_now)
    finished_at: str = field(default_factory=_now)
    dry_run: bool = True


@dataclass
class Finding:
    """
    A result attached to its task, asset, commands, and evidence, with a
    confidence level and remediation hypothesis (per the ARTEX report spec
    and the SEOJK 29 reporting expectation).
    """
    finding_id: str = field(default_factory=lambda: _uid("find"))
    engagement_id: str = ""
    title: str = ""
    asset_identifier: str = ""
    status: FindingStatus = FindingStatus.HYPOTHESIS
    confidence: Confidence = Confidence.LOW
    severity: str = "info"       # info|low|medium|high|critical (CVSS-ish)
    cwe: str = ""
    preconditions: str = ""
    evidence_request: str = ""   # request sent
    evidence_response: str = ""  # response observed
    tool_output_ref: str = ""
    impact: str = ""
    remediation: str = ""
    source_action_id: str = ""
    created_at: str = field(default_factory=_now)
    retest_history: list[str] = field(default_factory=list)


@dataclass
class ApprovalRequest:
    approval_id: str = field(default_factory=lambda: _uid("appr"))
    action: Optional[ActionRequest] = None
    reason: str = ""
    requested_at: str = field(default_factory=_now)
    decided_at: str = ""
    approver: str = ""
    granted: bool = False
    note: str = ""


@dataclass
class AuditEvent:
    event_id: str = field(default_factory=lambda: _uid("evt"))
    engagement_id: str = ""
    kind: str = ""               # decision|action|approval|finding|system
    payload: dict[str, Any] = field(default_factory=dict)
    actor: str = "system"
    at: str = field(default_factory=_now)
    prev_hash: str = ""
    this_hash: str = ""
