"""Downloading and reading the public lists. Only from the addresses below, only over https, without following a redirect, and with a size limit.

Nothing about this PC is sent: whole lists are downloaded and compared here. The one exception is a CVE number, asked for when a program on this PC has
the name of one on the CISA list. All text in these lists is somebody else's: it is shown as text and never run.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

HOSTS = {"raw.githubusercontent.com", "api.msrc.microsoft.com", "osv-vulnerabilities.storage.googleapis.com"}
CISA = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
MICROSOFT = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
OSV = "https://osv-vulnerabilities.storage.googleapis.com/{}/all.zip"
CVE = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{}/{}xxx/{}.json"
CVE_ID = re.compile(r"CVE-(\d{4})-(\d{4,7})")
MONTH = re.compile(r"\d{4}-[A-Z][a-z]{2}")
MB = 1024 * 1024
ENTRY_MAX = 20 * MB
PACKAGE = re.compile(rb'"package"\s*:\s*\{[^{}]*?"name"\s*:\s*"([^"\\]+)"')


class FeedError(Exception):
    """A list could not be used; the text is for the owner."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _open(url, headers, timeout):
    return urllib.request.build_opener(_NoRedirect).open(urllib.request.Request(url, headers=headers), timeout=timeout)


def fetch(url: str, target, limit: int, timeout: float = 60, opener=_open) -> Path:
    """Download to `target`, or keep what is there when the server says it has not changed. Raises FeedError; an old file then stays."""
    parts, target = urlsplit(url), Path(target)
    if parts.scheme != "https" or parts.hostname not in HOSTS:
        raise FeedError("this address is not on the list of allowed sources")
    mark, part = target.with_name(target.name + ".etag"), target.with_name(target.name + ".part")
    headers = {"User-Agent": "EverydayAI-Shield", "Accept": "application/json"}        # with "or anything else" Microsoft sends XML
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.is_file() and mark.is_file():
            headers["If-None-Match"] = mark.read_text(encoding="ascii")
        with opener(url, headers, timeout) as answer:
            size = 0
            with open(part, "wb") as out:
                while block := answer.read(MB):
                    size += len(block)
                    if size > limit:
                        raise FeedError(f"larger than {limit // MB} MB")
                    out.write(block)
            expected, tag = answer.headers.get("Content-Length"), answer.headers.get("ETag") or ""
        if expected and expected.isdigit() and int(expected) != size:
            raise FeedError("the download was cut off")
        mark.unlink(missing_ok=True)                             # an old mark never belongs to a new file
        os.replace(part, target)
        if tag.isascii() and "\n" not in tag and tag:
            mark.write_text(tag, encoding="ascii")
        return target
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return target
        raise FeedError("not found" if exc.code == 404 else f"the server answered {exc.code}") from None
    except (OSError, ValueError) as exc:
        raise FeedError(f"no connection ({type(exc).__name__})") from None


def read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise FeedError(f"not readable ({type(exc).__name__})") from None


def cve_url(cve: str) -> str:
    found = CVE_ID.fullmatch(cve)
    if not found:
        raise FeedError("not a CVE number")
    return CVE.format(found[1], found[2][:-3], cve)


# ---- the lists: each reader gives plain data and raises FeedError when the layout is not the known one

def cisa(data) -> list:
    """Weaknesses that are used in attacks, newest first."""
    try:
        rows = [{"cve": v["cveID"], "vendor": v["vendorProject"], "product": v["product"], "title": v["vulnerabilityName"], "date": v["dateAdded"]} for v in data["vulnerabilities"]]
    except (KeyError, TypeError):
        raise FeedError("its layout has changed") from None
    if not rows:
        raise FeedError("it is empty")
    return sorted(rows, key=lambda r: r["date"], reverse=True)


def months(data, count: int) -> list:
    """The newest monthly releases: ["2026-Dec", "2026-Nov"]."""
    try:
        rows = [(v["InitialReleaseDate"], v["ID"]) for v in data["value"] if MONTH.fullmatch(v["ID"])]
    except (KeyError, TypeError):
        raise FeedError("its layout has changed") from None
    if not rows:
        raise FeedError("it is empty")
    return [i for _d, i in sorted(rows, reverse=True)[:count]]


def microsoft(data, products) -> dict:
    """{product: [{"cve", "title", "fixed", "kb", "exploited"}]} for the product names asked for, from one monthly release."""
    try:
        ids = {p["ProductID"]: p["Value"] for p in data["ProductTree"]["FullProductName"] if p["Value"] in products}
        out: dict = {name: [] for name in products}
        for v in data["Vulnerability"]:
            used = any("Exploited:Yes" in ((t.get("Description") or {}).get("Value") or "") for t in v.get("Threats") or [])
            for fix in v.get("Remediations") or []:
                for name in {ids[i] for i in fix.get("ProductID") or [] if i in ids}:
                    if fix.get("FixedBuild"):
                        out[name].append({"cve": v["CVE"], "title": (v.get("Title") or {}).get("Value") or v["CVE"], "fixed": fix["FixedBuild"],
                                          "kb": (fix.get("Description") or {}).get("Value") or "", "exploited": used})
        return out
    except (KeyError, TypeError, AttributeError):
        raise FeedError("its layout has changed") from None


def _events(events) -> list:
    out, start = [], None
    for e in events:
        if "introduced" in e:
            start = "" if e["introduced"] == "0" else e["introduced"]
            out.append({"from": start, "below": "", "upto": ""})
        elif out and "fixed" in e:
            out[-1]["below"] = e["fixed"]
        elif out and "last_affected" in e:
            out[-1]["upto"] = e["last_affected"]
    return [_open_end(r) for r in out]


def _open_end(r) -> dict:
    """No fixed version is named: every version from the start on is affected, written as from 0."""
    return r if r["below"] or r["upto"] or r["from"] else {**r, "from": "0"}


def osv(path, names, clean=lambda n: n) -> tuple:
    """({package: [{"id", "ids", "title", "ranges", "versions", "malicious"}]}, entries that could not be read) for the packages asked for."""
    out, bad = {}, 0
    try:
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                if not info.filename.endswith(".json"):
                    continue
                if info.file_size > ENTRY_MAX:
                    bad += 1
                    continue
                raw = z.read(info)
                if not any(clean(n.decode("utf-8", "replace")) in names for n in PACKAGE.findall(raw)):
                    continue                                    # by far the most: decided without reading the entry as data
                try:
                    entry = json.loads(raw)
                    if entry.get("withdrawn"):
                        continue
                    for a in entry.get("affected") or []:
                        name = clean(a["package"]["name"])
                        if name in names:
                            ranges = [r for g in a.get("ranges") or [] if g.get("type") != "GIT" for r in _events(g["events"])]
                            out.setdefault(name, []).append({"id": entry["id"], "ids": [entry["id"], *(entry.get("aliases") or [])], "title": str(entry.get("summary") or entry["id"]),
                                                             "ranges": ranges, "versions": [str(v) for v in a.get("versions") or []], "malicious": entry["id"].startswith("MAL-")})
                except (ValueError, KeyError, TypeError, AttributeError):
                    bad += 1
    except (OSError, zipfile.BadZipFile, NotImplementedError) as exc:
        raise FeedError(f"not readable ({type(exc).__name__})") from None
    return out, bad


def _written_out(text) -> tuple:
    """(range or None, exact version or None) of a version written as a sentence, as GitHub does it: ">= 2.45.0, < 2.45.4". What is not fully understood gives nothing."""
    signs = {">=": "from", "<": "below", "<=": "upto", "=": "exact"}
    got: dict = {}
    for piece in text.split(","):
        m = re.fullmatch(r"\s*(<=|>=|<|=)\s*(v?\d\S*)\s*", piece)
        if not m or signs[m[1]] in got:
            return None, None
        got[signs[m[1]]] = m[2]
    if "exact" in got:
        return None, got["exact"] if len(got) == 1 else None
    return {"from": "", "below": "", "upto": "", **got}, None


def cve_record(data) -> list:
    """[{"vendor", "product", "ranges", "versions"}] from one CVE record."""
    try:
        out = []
        for a in data["containers"]["cna"].get("affected") or []:
            ranges, exact = [], []
            for v in a.get("versions") or []:
                if v.get("status") != "affected":
                    continue
                start, below, upto = str(v.get("version") or ""), str(v.get("lessThan") or ""), str(v.get("lessThanOrEqual") or "")
                if below or upto:
                    start = "" if start in ("0", "*", "unspecified", "n/a", below, upto) else start
                    ranges.append(_open_end({"from": start, "below": "" if below == "*" else below, "upto": "" if upto == "*" else upto}))
                elif re.match(r"v?\d", start):
                    exact.append(start)
                elif re.match(r"\s*[<=>]", start):
                    span, one = _written_out(start)
                    ranges += [span] if span else []
                    exact += [one] if one else []
            out.append({"vendor": str(a.get("vendor") or ""), "product": str(a.get("product") or ""), "ranges": ranges, "versions": exact})
        return out
    except (KeyError, TypeError, AttributeError):
        raise FeedError("its layout has changed") from None
