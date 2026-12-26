"""download_guard: a read-only tripwire for files that arrive from the web or from email.

It does not block anything (a real antivirus does that, before the file lands). It looks at what landed, in the folders you name, and says
what looks wrong: a program from the web, a file that is not what its name says, a missing web mark, a broken signature, a hash on your
own bad list. Parts: sources, enrichers, detectors, responders, store, pipeline, plus policy.toml as data. See README.md.
"""
from __future__ import annotations

DOWNLOAD_GUARD_VERSION = "0.4.0"

from .detectors import LocalHashList, TypeTriage, load_hash_list          # noqa: E402
from .engines import (ClamAvEngine, EShieldOnDemand, YaraEngine, locate_clamscan, locate_mpcmdrun, locate_yara,    # noqa: E402
                      powershell_mode_probe, subprocess_runner)
from .enrich import HashEnricher, MotwReader, SignatureEnricher, TypeSniffer, powershell_verifier    # noqa: E402
from .model import FileEvent, Finding, Verdict                            # noqa: E402
from .pipeline import Pipeline                                            # noqa: E402
from .policy import Policy, load as load_policy                           # noqa: E402
from .responders import AlertOnly, Quarantine, list_quarantined, restore  # noqa: E402
from .sources import CompositeSource, FolderSource, SysmonSource, default_folders    # noqa: E402
from .store import JsonlStore                                             # noqa: E402

__all__ = ["DOWNLOAD_GUARD_VERSION", "FileEvent", "Finding", "Verdict", "Pipeline", "Policy", "load_policy", "FolderSource", "default_folders",
           "MotwReader", "TypeSniffer", "HashEnricher", "SignatureEnricher", "powershell_verifier", "TypeTriage", "LocalHashList",
           "load_hash_list", "AlertOnly", "Quarantine", "list_quarantined", "restore", "CompositeSource", "SysmonSource", "JsonlStore", "EShieldOnDemand", "ClamAvEngine", "YaraEngine", "locate_mpcmdrun", "locate_clamscan", "locate_yara", "powershell_mode_probe",
           "subprocess_runner"]
