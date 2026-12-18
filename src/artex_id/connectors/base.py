"""
SIEM/SOAR sink interface + a fan-out dispatcher.

A sink receives PurpleEvents and forwards them somewhere a blue team can
consume. Sinks must never raise into the control plane: a broken SIEM
export must not stop a test or, worse, crash the gate. `SiemDispatcher`
therefore swallows and logs sink errors.
"""
from __future__ import annotations

from abc import ABC, abstractmethod

from ..telemetry import PurpleEvent


class SiemSink(ABC):
    name = "sink"

    @abstractmethod
    def emit(self, event: PurpleEvent) -> None:
        ...

    def close(self) -> None:  # optional
        pass


class SiemDispatcher:
    def __init__(self, sinks: list[SiemSink] | None = None):
        self.sinks = sinks or []
        self.errors: list[str] = []

    def add(self, sink: SiemSink) -> None:
        self.sinks.append(sink)

    def emit(self, event: PurpleEvent) -> None:
        for sink in self.sinks:
            try:
                sink.emit(event)
            except Exception as exc:  # never propagate into the control plane
                self.errors.append(f"{sink.name}: {exc}")

    def close(self) -> None:
        for sink in self.sinks:
            try:
                sink.close()
            except Exception:
                pass
