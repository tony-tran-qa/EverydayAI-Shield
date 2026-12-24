"""The owner's list of accepted risks (accepted_risks.json, local): a finding of a check, word for word, and the date until which it is accepted."""
from __future__ import annotations

import json
import os
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def load(file_setting, check_id: str) -> tuple:
    """({finding: expiry date}, lines for the details). Anything invalid accepts nothing."""
    if not file_setting:
        return {}, []
    path = Path(os.path.expandvars(os.path.expanduser(str(file_setting))))
    if not path.is_absolute():
        path = ROOT / path
    if not path.exists():
        return {}, []
    accepted = {}
    try:
        for entry in json.loads(path.read_text(encoding="utf-8-sig")).get("accepted", []):
            if entry.get("check") == check_id:
                accepted[str(entry["finding"])] = date.fromisoformat(str(entry["expires"]))
    except Exception as e:                                      # noqa: BLE001  a damaged list must not accept anything, whatever is wrong with it
        return {}, [f"Accepted-risk file could not be read, nothing accepted: {path} ({e})"]
    return accepted, []
