"""The page and the JSON file. Every value is escaped; the page holds no script and loads nothing from the internet."""
from __future__ import annotations

import json
import os
import re
from html import escape
from pathlib import Path

from . import VERSION

LATER = ("4. What left the PC?", "5. What is AI allowed to touch?", "6. Which libraries did AI add, and are they safe?",
         "8. What AI data is stored here, and how is it deleted?")
NOTE = "This shows records. It does not say that anything complies with a law or standard."


def _table(columns, rows) -> str:
    head = "".join(f"<th>{escape(str(c))}</th>" for c in columns)
    body = "".join("<tr>" + "".join(f"<td>{escape(str(v))}</td>" for v in row) + "</tr>" for row in rows)
    return f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def _card(a) -> str:
    out = [f'<section class="card {a.result.split()[0]}"><div class="head"><h2>{a.number}. {escape(a.question)}</h2><span class="badge">{escape(a.result)}</span></div>',
           f"<p>{escape(a.summary)}</p>"]
    if a.facts:
        out.append(_table(("Measure", "Value"), a.facts))
    if a.limits:
        out.append("<h3>What this does not show</h3><ul>" + "".join(f"<li>{escape(x)}</li>" for x in a.limits) + "</ul>")
    if a.tables:
        out.append("<details><summary>Details</summary>" + "".join(f"<h3>{escape(t['title'])}</h3>" + _table(t["columns"], t["rows"]) for t in a.tables) + "</details>")
    return "".join(out) + "</section>"


def _trend(trend) -> str:
    if not trend:
        return ""
    return ('<section class="card trend"><h2>Trend</h2>' + "".join(f"<h3>{escape(t['title'])}</h3>" + _table(t["columns"], t["rows"]) for t in trend["tables"])
            + "<ul>" + "".join(f"<li>{escape(n)}</li>" for n in trend["notes"]) + "</ul></section>")


def page(project, period, answers, made, trend=None) -> str:
    css = (Path(__file__).parent / "page.css").read_text(encoding="utf-8")
    title = f"AI evidence: {escape(project.name)}"
    glance = _table(("Question", "Result", "In short"), [(f"{a.number}. {a.question}", a.result, a.summary) for a in answers])
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title>'
            f"<style>{css}</style></head><body><main><h1>{title}</h1>"
            f'<p class="soft">{period.first} to {period.last}. Made {escape(made)} by EverydayAI-Shield, AI Evidence Report {VERSION}.</p>'
            f'<p class="note">{NOTE}</p>{glance}{_trend(trend)}{"".join(map(_card, answers))}'
            f'<section><h2>Not covered yet</h2><ul>{"".join(f"<li>{escape(x)}</li>" for x in LATER)}</ul></section></main></body></html>')


def data(project, period, answers, prints, made, trend=None) -> dict:
    return {"report": "ai-evidence", "version": VERSION, "made": made, "project": project.name, "period": [period.first.isoformat(), period.last.isoformat()], "note": NOTE,
            "answers": [vars(a) for a in answers], "trend": trend, "not_covered": list(LATER), "fingerprints": [{"file": f, "rows": n, "last_chain_value": v} for f, n, v in prints]}


def save(folder, project, period, html, content) -> Path:
    """Write both files and return the page's path. The same project and period give the same names, so a second run replaces the first."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    stem = f"ai-evidence_{re.sub(r'[^A-Za-z0-9._-]+', '-', project.name)}_{period.first}_{period.last}"
    for suffix, text in ((".json", json.dumps(content, indent=1, ensure_ascii=False)), (".html", html)):
        tmp = folder / (stem + suffix + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, folder / (stem + suffix))
    return folder / (stem + ".html")
