"""One look at the bulletins: download the public lists, compare them with this PC, and write a check for each weakness that applies. Started by hand, never by a scan.

No AI is asked. What is found is on at once: it was compared with the version that is installed here, so there is nothing to ask the owner.
"""
from __future__ import annotations

import json
import os
import re
import tomllib
from datetime import datetime
from pathlib import Path

from . import feeds, rules, versions

PRODUCTS = Path(__file__).with_name("products.toml")
NEEDS = Path(__file__).resolve().parent.parent / "requirements.txt"          # the packages that Shield itself uses
LAST = "last_look.json"
MONTHS = 2                                     # Windows updates hold all earlier ones, so the newest months are enough
OLD_YEARS = 5
RECORDS_PER_PROGRAM = 10                       # the newest entries: who has their fixes has the older ones too
LIMITS = {"cisa": 20 * feeds.MB, "month": 120 * feeds.MB, "list": 5 * feeds.MB, "record": 5 * feeds.MB, "PyPI": 300 * feeds.MB, "npm": 900 * feeds.MB}
CVE_PAGE = "https://www.cve.org/CVERecord?id="


def _names(ids, most=3) -> str:
    return ", ".join(ids[:most]) + (f" and {len(ids) - most} more" if len(ids) > most else "")


def needed(path=NEEDS) -> set:
    """The names of the packages that Shield needs, as Python writes them."""
    from .inventory import python_name
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return set()
    return {python_name(m[0]) for line in lines if (m := re.match(r"[A-Za-z0-9][\w.-]*", line))}


def together(entries) -> list:
    """[one number for each weakness]: entries that share a number are the same one. Its CVE number when it has one."""
    groups: list = []
    for e in entries:
        mine, rest = set(e["ids"]), []
        for g in groups:
            if g & mine:
                mine |= g
            else:
                rest.append(g)
        groups = [*rest, mine]
    return sorted((min(g, key=lambda i: (not i.startswith("CVE-"), i)) for g in groups), key=lambda i: [int(x) if x.isdigit() else 0 for x in i.split("-")], reverse=True)


class Look:
    """Collects what one look found and what it could not see."""

    def __init__(self, here, folder, say=print, fetch=feeds.fetch, now=None, products=PRODUCTS):
        self.here, self.cache, self.say, self._download = here, Path(folder) / "cache", say, fetch
        self.now = now or datetime.now().astimezone()
        self.products = tomllib.loads(Path(products).read_text(encoding="utf-8"))
        self.reached = False                   # did any source answer
        self.drafts: list = []
        self.unsure: list = []                 # "this may concern you", with a link
        self.old: dict = {}                    # {program: [numbers]}: the same for old entries, told in one line
        self.answers: list = []                # decided by products.toml
        self.missed: list = []                 # what was not looked at
        self.seen: list = []                   # what was compared, for the owner
        self.needed = needed()
        self.attacked: set = set()             # numbers of weaknesses used in attacks

    # ---- small helpers

    def get(self, url, name, limit):
        return feeds.read_json(self._fetch(url, self.cache / name, LIMITS[limit]))

    def _fetch(self, url, target, limit):
        file = self._download(url, target, limit)
        self.reached = True
        return file

    def part(self, title, work):
        """One source. A failure is written down and the others go on."""
        self.say(f"Looking at {title}...")
        try:
            self.seen.append(f"{title}: {work()}")
        except (feeds.FeedError, OSError, ValueError, KeyError, ImportError) as exc:
            text = str(exc) if isinstance(exc, feeds.FeedError) else type(exc).__name__
            self.missed.append(f"{title}: {text}")

    def doubt(self, name, cve, text):
        """An entry that cannot be decided. One from years ago is only counted, with its number."""
        if int(cve.split("-")[1]) < self.now.year - OLD_YEARS:
            self.old.setdefault(name, []).append(cve)
        else:
            self.unsure.append(f"{text}: {CVE_PAGE}{cve}")

    def add(self, **fields):
        fields["ids"] = tuple(dict.fromkeys(fields.get("ids", ())))[:200]
        try:
            self.drafts.append(rules.make(found=self.now.isoformat(timespec="minutes"), state="on", **fields))
        except rules.RuleError as exc:
            self.missed.append(f"{fields.get('name')}: no check could be made ({exc})")

    # ---- the sources

    def cisa(self):
        self.known = feeds.cisa(self.get(feeds.CISA, "cisa.json", "cisa"))
        self.attacked = {k["cve"] for k in self.known}
        return f"{len(self.known)} weaknesses that are used in attacks, newest from {self.known[0]['date']}"

    def microsoft(self):
        windows = self.here.windows
        names = {windows.name: ("windows", windows.name, [windows.version])}
        for product, start in self.products["microsoft"].items():
            found = [p.version for p in self.here.programs if rules.same_name(start, p.name)]
            if found:
                names[product] = ("program", start, found)
        listed, fixes = feeds.months(self.get(feeds.MICROSOFT, "microsoft.json", "list"), MONTHS), {n: [] for n in names}
        for month in listed:
            for name, rows in feeds.microsoft(self.get(f"{feeds.MICROSOFT.rsplit('/', 1)[0]}/cvrf/{month}", f"microsoft-{month}.json", "month"), names).items():
                fixes[name] += rows
        silent = []
        for name, (kind, start, have) in names.items():
            lowest = min(have, key=lambda v: versions.key(v) or [])
            open_ = [f for f in fixes[name] if versions.compare(lowest, f["fixed"]) == -1]
            if not fixes[name]:
                silent.append(name)
            if not open_:
                continue
            goal, ids = versions.highest(f["fixed"] for f in open_), sorted({f["cve"] for f in open_})
            used = sorted({f["cve"] for f in open_ if f["exploited"]} | (set(ids) & self.attacked))
            kb = next((f["kb"] for f in open_ if f["fixed"] == goal and f["kb"].isdigit()), "")
            self.add(id=f"microsoft:{start}", kind=kind, name=start, source="Microsoft", ranges=({"from": "", "below": goal, "upto": ""},), urgent=bool(used), ids=(*used, *ids),
                     title=f"{start} lacks fixes for {len(ids)} weakness(es)" + (f", {len(used)} of them used in attacks: {_names(used)}" if used else ""),
                     close="Install the newest updates in Windows Settings, Windows Update, and restart." + (f" The fix is KB{kb}." if kb else "") if kind == "windows"
                     else f"Update {start} to {goal} or newer.",
                     links=(f"https://support.microsoft.com/help/{kb}",) if kb else ("https://msrc.microsoft.com/update-guide",))
        if silent:
            self.missed.append(f"Microsoft: no entry with a version for {', '.join(silent)} in {', '.join(listed)}")
        return f"{', '.join(listed)} compared with {', '.join(sorted(n for n in names if n not in silent)) or 'nothing'}"

    def _candidates(self):
        """{installed program: the newest CISA entries that carry its name}. Microsoft's own products are compared above."""
        out, vague = {}, set()
        for k in self.known:
            if k["vendor"] == "Microsoft":
                continue
            starts = [p["program"] for p in self.products["part"] if rules.same_name(p["vendor"], k["vendor"]) and set(rules.words(p["product"])) <= set(rules.words(k["product"]))]
            starts = starts or [k["product"], f"{k['vendor']} {k['product']}"]
            vendor = rules.words(k["vendor"])
            for p in self.here.programs:
                about = rules.words(p.name) + rules.words(p.publisher)
                if any(rules.same_name(s, p.name) for s in starts) and (vendor[0] in about if vendor else False):
                    out.setdefault(p, []).append(k)
                elif "multiple products" in k["product"].lower() and vendor and vendor == rules.words(p.publisher)[:len(vendor)] and self._known(p, k["cve"]):
                    out.setdefault(p, []).append(k)
                elif "multiple products" in k["product"].lower() and vendor and vendor == rules.words(p.publisher)[:len(vendor)] and k["date"][:4] >= str(self.now.year - 1):
                    vague.add((p.name, k["cve"], k["title"]))
        return out, vague

    def _inside(self):
        """{installed program: [(entry, the part)]}: the entry names a part that this program carries in itself, for example Brotli in Node.js."""
        out: dict = {}
        for i in self.products["inside"]:
            for p in self.here.programs:
                if rules.same_name(i["program"], p.name):
                    out.setdefault(p, []).extend((k, part) for k in self.known for part in i["parts"] if set(rules.words(part)) <= set(rules.words(k["product"])))
        return out

    def _known(self, program, cve):
        return next((a for a in self.products.get("answer", []) if a["cve"] == cve and rules.same_name(a["program"], program.name)), None)

    def _answer(self, program, cve):
        """What products.toml knows about this weakness in this program: the ranges it is in, [] when Windows does not have it, or None. Told to the owner, so nothing is left out silently."""
        a = self._known(program, cve)
        if a is None:
            return None
        ranges, start = [], ""
        for fixed in a.get("fixed", []):                 # each line of versions has its own fix; a line between two of them has none
            ranges.append({"from": start, "below": fixed, "upto": ""})
            start = str(int(fixed.split(".")[0]) + 1)
        has = versions.affected(program.version, ranges)
        self.answers.append(f"{program.name} {program.version}: {cve} " + ("is in it" if has else "is fixed in it" if ranges else "is not on Windows") + f" ({a['link']})")
        return ranges

    def programs(self):
        found, vague = self._candidates()
        within = self._inside()
        for name, cve, title in sorted(vague):
            self.doubt(name, cve, f"{name}: {title}. The entry names no product")
        for program in [*found, *(p for p in within if p not in found)]:
            ranges, hits = [], []
            for k, part in [(k, "") for k in found.get(program, [])[:RECORDS_PER_PROGRAM]] + within.get(program, [])[:RECORDS_PER_PROGRAM]:
                known = self._answer(program, k["cve"])
                if known is not None:
                    if versions.affected(program.version, known):
                        ranges += [r for r in known if versions.affected(program.version, [r])]
                        hits.append(k)
                    continue
                try:
                    record = feeds.cve_record(self.get(feeds.cve_url(k["cve"]), f"{k['cve']}.json", "record"))
                except feeds.FeedError as exc:
                    self.doubt(program.name, k["cve"], f"{program.name} {program.version}: {k['title']}. The record is {exc}")
                    continue
                mine = [a for a in record if set(rules.words(a["product"])) & set(rules.words(program.name))] or ([] if part else record)      # versions of a part are not versions of the program
                if not mine:
                    if int(k["cve"].split("-")[1]) >= self.now.year - 1:
                        self.doubt(program.name, k["cve"], f"{program.name} {program.version} contains {part}: {k['title']}. Look whether this version has the fix")
                    continue
                usable = [r for a in mine for r in a["ranges"] if any(r.values()) and all(versions.key(v) for v in r.values() if v)]
                exact = [v for a in mine for v in a["versions"]]
                if not usable and not exact:
                    self.doubt(program.name, k["cve"], f"{program.name} {program.version}: {k['title']}. The record gives no version to compare")
                elif versions.affected(program.version, usable, exact):
                    ranges += [r for r in usable if versions.affected(program.version, [r])] or [{"from": program.version, "below": "", "upto": program.version}]
                    hits.append(k)
            if hits:
                goal = versions.highest(r["below"] for r in ranges)
                ids = [k["cve"] for k in hits]
                self.add(id=f"cisa:{program.name}", kind="program", name=program.name, source="CISA", urgent=True, ids=ids,
                         ranges=tuple({"from": r["from"], "below": r["below"], "upto": r["upto"]} for r in {json.dumps(r, sort_keys=True): r for r in ranges}.values()),
                         title=f"{program.name} {program.version} has {len(ids)} weakness(es) used in attacks: {_names(ids)}",
                         close=f"Update {program.name}" + (f" to {goal} or newer." if goal else " to the newest version, or remove it."), links=tuple(CVE_PAGE + c for c in ids[:3]))
        self.unsure += [f"{name}: {len(set(cves))} old entries give no version to compare: {_names(sorted(set(cves), reverse=True))}" for name, cves in sorted(self.old.items())]
        return f"{len(self.here.programs)} installed programs compared with the CISA list, {len(found)} have a name on it"

    def packages(self, ecosystem, kind, have, clean):
        """`have`: {name: [versions]}"""
        if not have:
            return "no packages here"
        file = self._fetch(feeds.OSV.format(ecosystem), self.cache / f"osv-{ecosystem}.zip", LIMITS[ecosystem])
        found, bad = feeds.osv(file, set(have), clean)
        if bad:
            self.missed.append(f"{ecosystem} packages: {bad} entries could not be read")
        for name, entries in sorted(found.items()):
            mine = [e for e in entries if any(versions.affected(v, e["ranges"], e["versions"]) for v in have[name])]
            if not mine:
                continue
            evil, ids = [e for e in mine if e["malicious"]], [i for e in mine for i in e["ids"]]
            used, numbers = sorted(set(ids) & self.attacked), together(mine)
            hit = [r for e in mine for r in e["ranges"] if any(versions.affected(v, [r]) for v in have[name])]
            exact = sorted({v for v in have[name] for e in mine if not versions.affected(v, e["ranges"]) and versions.affected(v, (), e["versions"])})
            goal, here = versions.highest(r["below"] for r in hit), ", ".join(have[name])
            self.add(id=f"osv:{ecosystem}:{name}", kind=kind, name=name, source="OSV", urgent=bool(evil or used), ids=ids, versions=tuple(exact), ranges=tuple(hit),
                     title=(f"{name} {here} is reported as malicious: {_names([e['id'] for e in evil])}" if evil else
                            f"{name} {here} has {len(numbers)} known weakness(es)" + (f", {len(used)} of them used in attacks: {_names(used)}" if used else f": {_names(numbers)}")),
                     close=(f"Remove {name} now, and change the passwords and keys this PC holds." if evil else f"Update {name} to {goal} or newer." if goal else
                            f"Nothing to do yet for {name}: there is no version with the fix. " + ("Do not remove it, Shield needs it." if kind == "python" and name in self.needed else "Remove it if you do not need it.")),
                     links=tuple(f"https://osv.dev/vulnerability/{e['id']}" for e in (evil or mine)[:3]))
        return f"{len(have)} packages compared"

    def run(self):
        self.known = []
        self.part("the CISA list", self.cisa)
        self.part("Microsoft's monthly releases", self.microsoft)
        if self.known:
            self.part("installed programs", self.programs)
        if self.answers:
            self.seen.append("known answers: " + "; ".join(self.answers))
        from .inventory import python_name
        self.part("Python packages (OSV)", lambda: self.packages("PyPI", "python", {n: [v] for n, v in self.here.python.items()}, python_name))
        self.part("npm packages (OSV)", lambda: self.packages("npm", "npm", {n: sorted(v) for n, v in self.here.npm.items()}, lambda n: n))
        return self


def look(here, folder=None, say=print, by_itself=False, **more) -> dict:
    """Look, merge the drafts into the rules, and write down what was seen. Raises RuleError when the rules cannot be read or written.
    `by_itself`: nobody pressed the button. When no source could be reached then, the PC was offline: nothing is written, and the last look stays."""
    folder = Path(folder) if folder else rules.default_folder()
    store = rules.Store(folder)
    old = store.load()                         # first: a damaged file is reported before anything is downloaded
    done = Look(here, folder, say, **more).run()
    if by_itself and not done.reached:
        return {**last_look(folder), "offline": True}
    before = last_look(folder)
    # a source that could not be read says nothing about its old drafts, so they stay
    failed = " ".join(done.missed)
    lost = {"Microsoft": "Microsoft's monthly" in failed, "CISA": "CISA list" in failed or "installed programs" in failed, "OSV": "(OSV)" in failed}
    now = {d.id for d in done.drafts}
    new = rules.merge(old, done.drafts + [r for r in old if r.state == "draft" and r.id not in now and lost.get(r.source)])
    store.save(new)
    result = {"when": done.now.isoformat(timespec="seconds"), "complete": before.get("complete", "") if done.missed else done.now.isoformat(timespec="seconds"), "seen": done.seen, "missed": done.missed, "unsure": done.unsure[:200],
              "drafts": sum(r.state == "draft" for r in new), "on": sum(r.state == "on" for r in new),
              "found": len(live := [r for r in new if r.state == "on" and r.id in now]), "urgent": sum(r.urgent for r in live)}
    tmp = folder / (LAST + ".tmp")
    tmp.write_text(json.dumps(result, indent=1, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, folder / LAST)
    return result


def last_look(folder=None) -> dict:
    """What the newest look wrote down; {} when there was none or it cannot be read."""
    try:
        data = json.loads(((Path(folder) if folder else rules.default_folder()) / LAST).read_text(encoding="utf-8"))
        datetime.fromisoformat(data["when"])
        return data if all(isinstance(data[k], list) for k in ("seen", "missed", "unsure")) else {}
    except (OSError, ValueError, KeyError, TypeError):
        return {}
