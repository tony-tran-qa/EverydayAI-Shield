"""The recovery sheet: one printable page with what to do, in the right order, when a sign-in of an AI tool may be stolen.

It lists the accounts that show signs of use on this PC first. For that it only looks whether certain files are there (recovery.toml); it never
opens one, and no account name or key is on the page. The page is made on request, holds no script, and loads nothing from the internet.
Nothing is signed out, deleted or sent by Shield: you do the steps yourself.

    python recovery.py            make the page and print where it is
"""
from __future__ import annotations

import glob
import os
import sys
import tomllib
from dataclasses import dataclass
from datetime import date
from html import escape
from pathlib import Path

from file_access import expand

BASE_DIR = Path(__file__).resolve().parent
ACCOUNTS = BASE_DIR / "recovery.toml"
FILE_NAME = "recovery-sheet.html"
OLD_AFTER = 180                              # days after which the page says that the steps may have changed
FIRST = (
    ("Take this PC off the network", "Pull the cable or switch Wi-Fi off, and close your AI tools. Do not type a password on this PC until it is clean: a program that steals sign-ins can also read what you type."),
    ("Use another device you trust", "A phone or another computer. Do all steps below there. Print this page or take a picture of it."),
    ("Secure your e-mail account first", "Sign-in links and password resets go there. New password, two-factor sign-in, and sign out all other devices."),
    ("Then the accounts below, one by one", "Ending the sessions matters most. A new password alone does not always end a session that somebody already holds."),
)
AFTER = (
    ("Replace the other keys that were on this PC", "Keys in .env files, in settings of MCP servers, and passwords saved in the browser. The Shield card Env Secrets Exposure names the places it knows."),
    ("Clean this PC", "Run a full scan with your antivirus, and an offline scan if it has one. If something was found, resetting Windows is the safe way. Copy your work first, but no programs."),
    ("Come back", "Start Shield and look at every card that is not PASS. Sign in to your tools again, one at a time."),
    ("Watch for two weeks", "Bills, usage pages, security histories, and commits that are not yours. Keep dates and pictures of what you find; support will ask for them."),
)


@dataclass(frozen=True)
class Account:
    name: str
    signs: tuple
    steps: tuple
    links: tuple                             # (label, address)
    checked: date


def load(path=ACCOUNTS) -> list:
    with open(path, "rb") as fh:
        blocks = tomllib.load(fh)["account"]
    out = []
    for b in blocks:
        links = tuple((str(label), str(address)) for label, address in b["links"])
        if not all(address.startswith("https://") for _l, address in links):
            raise ValueError(f"{b['name']}: a link does not start with https://")
        out.append(Account(b["name"], tuple(b["signs"]), tuple(b["steps"]), links, b["checked"]))
    return out


def here(account: Account, env) -> bool:
    return any(glob.glob(expand(sign, env), include_hidden=True) for sign in account.signs)


def _step(title, text) -> str:
    return f'<li><span class="box"></span><div><b>{escape(title)}.</b> {escape(text)}</div></li>'


def _card(account: Account, today: date) -> str:
    old = (today - account.checked).days > OLD_AFTER
    steps = "".join(f'<li><span class="box"></span><div>{escape(s)}</div></li>' for s in account.steps)
    links = "".join(f'<li>{escape(label)}: <a href="{escape(address)}" rel="noreferrer">{escape(address)}</a></li>' for label, address in account.links)
    said = f"Steps checked on {account.checked}." + (" That is a while ago: if a step does not match, follow the official help." if old else "")
    return f'<section class="card"><h2>{escape(account.name)}</h2><ul class="steps">{steps}</ul>' + (f"<ul>{links}</ul>" if links else "") + f'<p class="soft">{said}</p></section>'


CSS = """
.card{--c:var(--partly)}ul.steps,ol.steps{list-style:none;padding:0}.steps li{display:flex;gap:10px;align-items:flex-start;margin:8px 0}.box{flex:none;width:15px;height:15px;border:1.5px solid var(--soft);border-radius:3px;margin-top:4px}
a{color:inherit;overflow-wrap:anywhere}section{break-inside:avoid}@media print{main{padding:0;max-width:none}body{font-size:11pt}.card{padding:8px 12px;margin:10px 0}}
"""


def page(found, others, today: date) -> str:
    css = (BASE_DIR / "ai_evidence" / "page.css").read_text(encoding="utf-8") + CSS
    title = "If a sign-in may be stolen"
    first = "".join(_step(*s) for s in FIRST)
    after = "".join(_step(*s) for s in AFTER)
    seen = "".join(_card(a, today) for a in found) or '<p class="soft">No account of a known AI tool shows signs of use on this PC.</p>'
    rest = "".join(_card(a, today) for a in others)
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title><style>{css}</style></head>'
            f'<body><main><h1>{title}</h1><p class="soft">Recovery sheet, made {today} by EverydayAI-Shield. Print it now and keep it: in an emergency this PC should stay switched off the network.</p>'
            f'<h2>First</h2><ul class="steps">{first}</ul><h2>Accounts with signs of use on this PC</h2>{seen}'
            + (f"<h2>If you also use one of these</h2>{rest}" if rest else "") +
            f'<h2>After that</h2><ul class="steps">{after}</ul>'
            '<p class="note">This is a checklist, not a diagnosis. Shield cannot tell whether a sign-in was stolen, and it did none of these steps for you.</p></main></body></html>')


def default_out(env=None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get("USERPROFILE") or env.get("HOME") or ".") / "EverydayAI" / "recovery"


def make(out=None, env=None, today=None, accounts=None) -> Path:
    """Write the page and return its path. A second run replaces the first."""
    env, today = os.environ if env is None else env, today or date.today()
    accounts = load() if accounts is None else accounts
    found = [a for a in accounts if here(a, env)]
    out = Path(out) if out else default_out(env)
    out.mkdir(parents=True, exist_ok=True)
    tmp = out / (FILE_NAME + ".tmp")
    tmp.write_text(page(found, [a for a in accounts if a not in found], today), encoding="utf-8")
    os.replace(tmp, out / FILE_NAME)
    return out / FILE_NAME


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    print(make())
