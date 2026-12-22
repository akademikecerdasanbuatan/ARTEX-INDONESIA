"""
External anchors: a copy of the latest audit hash, kept off the server.

A signature proves that nobody without the key changed an event. It cannot
prove that the newest events were not simply cut off, nor stop someone who
holds both the server and the key from rewriting history. For that, the
latest hash must also live somewhere the server's administrator does not
control. An anchor record is small and contains no findings:

    {"engagement_id", "seq", "head_hash", "at", "key_id", "signature"}

Two destinations are supported:
  FileAnchor     a JSONL file on separate storage (WORM bucket mount, NFS
                 share owned by another unit). Read back at every start.
  WebhookAnchor  POST to a collector or SIEM the console can write to but not
                 edit. One-way: nothing is read back, so an auditor passes the
                 collector's records to `python -m artex_id.audit_tool verify`.

A file on the same disk as the audit log is NOT an external anchor.
"""
from __future__ import annotations

import json
import os
import threading
import urllib.request
from pathlib import Path
from urllib.parse import urlparse


class FileAnchor:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.error = ""

    def publish(self, record: dict) -> None:
        """Append one record. A failure is remembered, not raised: each later
        record covers all earlier events, so the next success closes the gap."""
        flags = os.O_WRONLY | os.O_APPEND
        if record["seq"] == 1:
            flags |= os.O_CREAT
        # Otherwise a missing file means an unmounted share. Creating it here
        # would silently anchor to the local disk.
        try:
            fd = os.open(self.path, flags, 0o640)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            self.error = ""
        except OSError as exc:
            self.error = f"hash luar gagal ditulis: {exc}"

    def read(self) -> list[str]:
        """Anchor lines. Missing file = no anchors; any other error raises."""
        try:
            return self.path.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            return []

    def close(self) -> None:
        pass


class WebhookAnchor:
    """Sends the latest record from a background thread, so a slow collector
    never blocks the audit log. If records queue up, only the newest is sent."""

    def __init__(self, url: str, token: str = "", timeout: float = 5.0, retry: float = 10.0):
        u = urlparse(url)
        if u.scheme != "https" and not (u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost", "::1")):
            raise ValueError("URL hash luar harus https://")
        self.url, self.token, self.timeout, self.retry = url, token, timeout, retry
        self.error = ""
        self._latest: dict | None = None
        self._closing = False
        self._cv = threading.Condition()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def publish(self, record: dict) -> None:
        with self._cv:
            self._latest = record
            self._cv.notify()

    def read(self) -> None:
        return None          # write-only destination

    def _send(self, record: dict) -> None:
        req = urllib.request.Request(self.url, data=json.dumps(record).encode(), method="POST")
        req.add_header("Content-Type", "application/json")
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        with urllib.request.urlopen(req, timeout=self.timeout):
            pass

    def _loop(self) -> None:
        while True:
            with self._cv:
                while self._latest is None and not self._closing:
                    self._cv.wait()
                if self._latest is None:
                    return
                record, self._latest = self._latest, None
            try:
                self._send(record)
                self.error = ""
            except Exception as exc:  # network errors come in many types
                self.error = f"hash luar gagal dikirim: {exc}"
                with self._cv:
                    if self._closing:
                        return
                    if self._latest is None:
                        self._latest = record
                    self._cv.wait(self.retry)

    def close(self) -> None:
        """Try to deliver what is pending, for at most two timeouts."""
        with self._cv:
            self._closing = True
            self._cv.notify()
        self._thread.join(self.timeout * 2)
