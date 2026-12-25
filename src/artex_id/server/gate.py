"""
WebApprovalGate — a blocking ApprovalGate decided from the web console.

When the orchestrator (running in a background thread) hits an action that
needs a human, `request()` parks the request and BLOCKS that worker thread
until a named operator decides it in the console (`decide()`), or a timeout
elapses. On timeout, or if the whole run is cancelled (kill switch), the
default is REFUSE — the safe direction.

The human is genuinely on the execution path: nothing above the auto tier
proceeds until a person clicks approve.
"""
from __future__ import annotations

import threading

from ..models import ActionRequest, ApprovalRequest, _now
from ..approval import ApprovalGate


class AlreadyDecided(Exception):
    """Someone decided first, or the run was stopped. The first decision
    stands: a later approval never overrides a refusal."""


class WebApprovalGate(ApprovalGate):
    def __init__(self, timeout: float | None = 900.0):
        self.pending: dict[str, ApprovalRequest] = {}
        self._events: dict[str, threading.Event] = {}
        self._lock = threading.Lock()
        self.timeout = timeout
        self._cancelled = threading.Event()
        self.history: list[ApprovalRequest] = []

    def request(self, action: ActionRequest, reason: str) -> ApprovalRequest:
        ar = ApprovalRequest(action=action, reason=reason)
        ev = threading.Event()
        with self._lock:
            if not self._cancelled.is_set():
                self.pending[ar.approval_id] = ar
                self._events[ar.approval_id] = ev
        if not self._cancelled.is_set():
            ev.wait(self.timeout)
        with self._lock:                 # decide() can no longer change it after this
            self.pending.pop(ar.approval_id, None)
            self._events.pop(ar.approval_id, None)
            if not ar.decided_at:
                ar.granted = False
                ar.decided_at = _now()
                if self._cancelled.is_set():
                    ar.approver = "system:cancelled"
                    ar.note = "run dibatalkan (kill switch); aksi tidak dijalankan"
                else:
                    ar.approver = "system:timeout"
                    ar.note = "tidak ada keputusan dalam batas waktu; ditolak (default aman)"
            self.history.append(ar)
        return ar

    def list_pending(self) -> list[ApprovalRequest]:
        with self._lock:
            return [a for a in self.pending.values() if not a.decided_at]

    def decide(self, approval_id: str, approver: str, granted: bool, note: str = "") -> ApprovalRequest:
        if not isinstance(granted, bool):
            raise ValueError("granted harus true atau false")
        if not approver.strip():
            raise ValueError("nama/jabatan approver wajib diisi")
        with self._lock:
            ar = self.pending.get(approval_id)
            if ar is None:
                raise KeyError(f"approval {approval_id} tidak ditemukan / sudah diputus")
            if ar.decided_at:
                raise AlreadyDecided(f"sudah diputus oleh {ar.approver}: "
                                     + ("disetujui" if ar.granted else "ditolak"))
            if self._cancelled.is_set():
                raise AlreadyDecided("run sudah dihentikan; aksi tidak dijalankan")
            ar.approver = approver.strip()
            ar.granted = granted
            ar.note = note
            ar.decided_at = _now()
            self._events[approval_id].set()
        return ar

    def cancel_all(self) -> None:
        self._cancelled.set()
        with self._lock:
            for ev in self._events.values():
                ev.set()
