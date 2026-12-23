"""Read signature files: parse the TOML, check the schema, check the manifest. Nothing here can raise to the caller: every
problem becomes a sentence in LoadResult.problems, and a bad file is left out (never half-used)."""
from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from . import manifest
from .rules import RULE_TYPES
from .signatures import Signature, build

DEFAULT_FOLDER = Path(__file__).with_name("signatures")


@dataclass
class LoadResult:
    signatures: list = field(default_factory=list)
    problems: list = field(default_factory=list)          # schema and parse problems (a rule is missing from the run)
    integrity: list = field(default_factory=list)         # manifest problems (a rule file changed, appeared or vanished)

    @property
    def trusted(self) -> bool:
        return not self.integrity


def load_signatures(folder=DEFAULT_FOLDER) -> LoadResult:
    folder = Path(folder)
    result = LoadResult()
    if not folder.is_dir():
        result.problems.append(f"signature folder not found: {folder.name}")
        result.integrity.append("no signature folder, so nothing can be checked against a manifest")
        return result
    result.integrity = manifest.verify(folder)
    seen = {}
    for path in sorted(folder.glob("*.toml")):
        try:
            raw = path.read_bytes()
            data = tomllib.loads(raw.decode("utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            result.problems.append(f"{path.name}: cannot be read ({type(exc).__name__})")
            continue
        import hashlib
        sig, problems = build(data, path.name, hashlib.sha256(raw).hexdigest(), RULE_TYPES)
        result.problems.extend(problems)
        if sig is None:
            continue
        if sig.id in seen:
            result.problems.append(f"{path.name}: id {sig.id} is already used by {seen[sig.id]}")
            continue
        seen[sig.id] = path.name
        result.signatures.append(sig)
    return result
