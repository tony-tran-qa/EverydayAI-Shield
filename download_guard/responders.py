"""Responders: what happens after a verdict. Alert only is the default and the only one built.

A Responder has `respond(verdict) -> list[str]` (what it did, one line each, for the log). AlertOnly changes nothing on the PC: the alert is
the check result and the stored record. A quarantine responder (move the file into a Shield-owned folder, never delete, log every move, show
the restore command) is a Phase 5 item that changes files, so it is not here until it is asked for.
"""
from __future__ import annotations

from typing import Protocol


class Responder(Protocol):
    def respond(self, verdict) -> list: ...


class AlertOnly:
    def respond(self, verdict) -> list:
        return []
