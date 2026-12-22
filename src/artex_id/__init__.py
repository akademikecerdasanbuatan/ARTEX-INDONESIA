"""
ARTEX-ID — reference control plane for an authorized, human-gated AI
penetration-testing agent, tailored to Indonesian financial-services
requirements (OJK / BI / BSSN).

This package is the *control plane*: scope enforcement, policy gate,
human approval, audit, evidence, orchestration. It deliberately contains
no exploitation code. Capabilities are added as ToolAdapters that wrap
standard, authorized assessment tools, and anything that proves impact is
a human-approved, out-of-band step.
"""
from .models import (
    RulesOfEngagement, ScopeRule, RiskTier, Finding, FindingStatus,
    Confidence, ActionRequest, Asset,
)
from .orchestrator import Orchestrator
from .policy import PolicyEngine
from .roe_auth import ArmingError, RoeSignature, sign_roe, verify_roe
from .scope import ScopeGuard
from .planner import RuleBasedPlanner, LLMPlanner, Planner, SignedPlanner
from .sandbox import Sandbox, SandboxConfig
from .agentauth import (
    AgentIdentity, AgentRegistry, AgentAuthenticator, MessageSigner, new_key,
)

__version__ = "0.5.0"
__all__ = [
    "Orchestrator", "PolicyEngine", "ScopeGuard",
    "RulesOfEngagement", "ScopeRule", "RiskTier",
    "Finding", "FindingStatus", "Confidence", "ActionRequest", "Asset",
    "RuleBasedPlanner", "LLMPlanner", "Planner", "SignedPlanner",
    "Sandbox", "SandboxConfig",
    "AgentIdentity", "AgentRegistry", "AgentAuthenticator", "MessageSigner", "new_key",
    "ArmingError", "RoeSignature", "sign_roe", "verify_roe",
]
