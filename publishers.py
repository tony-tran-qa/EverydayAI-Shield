"""Who signed a program, as Windows itself checks it (Authenticode). The answer is kept until the file changes, or for six hours. Read-only."""
from __future__ import annotations

import os
import re
import time

from download_guard.enrich import powershell_verifier
from process_utils import run_hidden

KEEP = 6 * 3600
_CN = re.compile(r"(?:^|,\s*)CN=(\"[^\"]+\"|[^,]+)")
_known: dict = {}                                     # path -> ((size, changed), looked at, (status, signer))


def signatures(paths, verify=None, clock=time.monotonic) -> dict:
    """{path: (status, signer)} as Windows says it. One that is missing here is not there, or Windows gave no answer."""
    now, state, ask = clock(), {}, []
    for path in dict.fromkeys(paths):
        try:
            st = os.stat(path)
        except (OSError, ValueError):
            continue
        state[path] = (st.st_size, st.st_mtime_ns)
        if path not in _known or _known[path][0] != state[path] or now - _known[path][1] > KEEP:
            ask.append(path)
    answers = (verify or powershell_verifier(run=run_hidden))(ask) if ask else {}
    for path in ask:
        _known.pop(path, None)
        if path in answers:                           # no answer is not remembered
            _known[path] = (state[path], now, answers[path])
    return {path: _known[path][2] for path in state if path in _known}


def signed_by(paths, verify=None, clock=time.monotonic) -> dict:
    """{path: publisher} of the programs that have a valid signature. One that is missing here is not signed, or it could not be told."""
    names = {path: _CN.search(signer or "") for path, (status, signer) in signatures(paths, verify, clock).items() if status == "Valid"}
    return {path: name[1].strip('"').strip() for path, name in names.items() if name}
