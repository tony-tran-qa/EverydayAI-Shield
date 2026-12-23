"""How old is this package version? Asks the public npm or PyPI registry: the same place, and the same name, that the install itself would use.

Only the package name is sent. Answers are kept in a small local file, so a name is asked about once. Off unless the owner allows it
(approvals.py, action "look_up_package_age").
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HOSTS = {"npm": "registry.npmjs.org", "pypi": "pypi.org"}
MAX_BYTES = 30 * 1024 * 1024
KEEP = 2000


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch_json(url: str, timeout: float):
    """(data, "") or (None, reason). reason is "missing" when the registry says there is no such package."""
    request = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "package-age-check"})
    try:
        with urllib.request.build_opener(_NoRedirect).open(request, timeout=timeout) as answer:
            body = answer.read(MAX_BYTES + 1)
        return (None, "answer too large") if len(body) > MAX_BYTES else (json.loads(body), "")
    except urllib.error.HTTPError as exc:
        return None, "missing" if exc.code == 404 else f"http {exc.code}"
    except Exception as exc:
        return None, type(exc).__name__


def _when(text):
    try:
        found = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
        return found if found.tzinfo else found.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def npm_dates(data, version):
    times = data.get("time") if isinstance(data.get("time"), dict) else {}
    tags = data.get("dist-tags") if isinstance(data.get("dist-tags"), dict) else {}
    real = version if version in times else tags.get(version or "latest") or tags.get("latest")
    return real, _when(times.get(real)), _when(times.get("created"))


def pypi_dates(data, version, exact):
    releases = data.get("releases") if isinstance(data.get("releases"), dict) else {}
    dated = {v: min((d for d in (_when(f.get("upload_time_iso_8601")) for f in files) if d), default=None) for v, files in releases.items()}
    dated = {v: d for v, d in dated.items() if d}
    real = version if exact else (data.get("info") or {}).get("version")
    return real, dated.get(real), min(dated.values(), default=None)


class AgeLookup:
    """look(package) -> {"version", "age_days", "package_age_days", "problem"}. Never raises."""

    def __init__(self, cache_path, fetch=fetch_json, clock=lambda: datetime.now(timezone.utc), timeout=4.0):
        self.path, self._fetch, self._clock, self.timeout = Path(cache_path), fetch, clock, timeout

    def _load(self) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save(self, cache):
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_name(f"{self.path.name}.{os.getpid()}.tmp")
            tmp.write_text(json.dumps(dict(list(cache.items())[-KEEP:])), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError:
            pass

    def look(self, package) -> dict:
        if package.registry not in HOSTS:
            return {"problem": "not from a registry"}
        key, cache = f"{package.registry}:{package.name}@{package.version}", self._load()
        row = cache.get(key) if package.exact else None     # only a fixed version keeps its date; "latest" moves
        if not isinstance(row, dict):
            quoted = urllib.parse.quote(package.name, safe="@")
            url = f"https://{HOSTS[package.registry]}/" + (quoted if package.registry == "npm" else f"pypi/{quoted}/json")
            data, reason = self._fetch(url, self.timeout)
            if not isinstance(data, dict):
                return {"problem": reason or "answer not understood"}
            real, published, created = npm_dates(data, package.version) if package.registry == "npm" else pypi_dates(data, package.version, package.exact)
            if package.exact and real != package.version and package.registry == "npm":
                return {"problem": "missing"}
            if published is None:
                return {"problem": "missing" if package.exact else "no publish date"}
            row = {"version": real, "published": published.isoformat(), "created": (created or published).isoformat()}
            if package.exact:
                self._save({**cache, key: row})
        published, created = _when(row.get("published")), _when(row.get("created"))
        if published is None or created is None:
            return {"problem": "no publish date"}
        now = self._clock()
        return {"version": row.get("version"), "age_days": (now - published).total_seconds() / 86400, "package_age_days": (now - created).total_seconds() / 86400}
