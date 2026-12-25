"""The answer of `netstat -ano`, read by its form. The words for the state are translated on a Windows in another language ("ABHÖREN" for "LISTENING"), the columns and addresses are not."""
from __future__ import annotations

from dataclasses import dataclass

NOBODY = ("0.0.0.0:0", "[::]:0")                     # the other side of a port that only waits
OPEN = ("ESTABLISHED", "CLOSE_WAIT")
OTHER = ("LISTENING", "TIME_WAIT", "SYN_SENT", "SYN_RECEIVED", "FIN_WAIT_1", "FIN_WAIT_2", "LAST_ACK", "CLOSING", "CLOSED", "BOUND", "DELETE_TCB")


@dataclass(frozen=True)
class Row:
    local: str
    remote: str
    state: str
    pid: str
    line: str

    @property
    def listens(self) -> bool:
        return self.state == "LISTENING" or self.remote in NOBODY

    @property
    def open(self) -> bool:
        """Data can go over it. A state in another language counts as open: rather one connection too many than none at all. A closed one belongs to no program (0)."""
        return self.state in OPEN or (self.state not in OTHER and not self.listens and self.pid != "0")


def rows(text: str) -> list:
    """Every TCP line."""
    out = []
    for line in text.splitlines():
        cols = line.split()
        if len(cols) >= 4 and cols[0].upper().startswith("TCP") and cols[-1].isdigit():
            out.append(Row(cols[1], cols[2], " ".join(cols[3:-1]).upper(), cols[-1], line))
    return out
