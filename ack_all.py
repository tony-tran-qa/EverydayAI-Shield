"""Acknowledge all warnings in one step.

WARN and WARN-RISK (accepted risk) are covered, counted the same way the per-card Reviewed buttons are. A FAIL or ERROR is covered only
when it is over: the check looked again and it was gone. The question names each of them. One that is still there is never touched, so a real problem cannot be cleared by accident. Marking an accepted risk reviewed only records that you have seen it:
the acceptance itself (file and expiry date) is not changed.
Two kinds of waiting item are cleared, the same two the per-card buttons clear one at a time:
  * a check that waits for you (its module has acknowledge()) and is WARN now: acknowledge() is called;
  * earlier findings in the findings history that you have not reviewed yet: marked reviewed. Exactly the ones that were shown.
Pure logic, no GUI, so it can be tested without a display."""


from history import can_be_seen_together


def title(check_id: str) -> str:
    return check_id.replace("_", " ").title()


def plan(results, modules, history) -> dict:
    """What the button would clear: check_id -> {"ack": bool, "findings": how many warnings, "over": ["FAIL", ...] that are over, "rows": their numbers in the history}."""
    todo = {}
    for r in results:
        if r.status == "WARN" and callable(getattr(modules.get(r.check_id), "acknowledge", None)):
            todo[r.check_id] = _none(True)
    if history:
        for row in history.unreviewed():
            if can_be_seen_together(row):
                item = todo.setdefault(row["check_id"], _none(False))
                item["rows"].append(row["id"])
                if row["status"] in ("FAIL", "ERROR"):
                    item["over"].append(row["status"])
                else:
                    item["findings"] += 1
    return todo


def _none(ack: bool) -> dict:
    return {"ack": ack, "findings": 0, "over": [], "rows": []}


def describe(todo: dict) -> str:
    """The lines shown in the confirmation box, one per check."""
    lines = []
    for check_id, item in todo.items():
        parts = []
        if item["ack"]:
            parts.append("waiting warning")
        if item["findings"]:
            parts.append(f"{item['findings']} earlier warning(s) in the history")
        parts += [f"{item['over'].count(s)} {s} that is over" if item["over"].count(s) == 1 else f"{item['over'].count(s)} {s} that are over" for s in ("FAIL", "ERROR") if s in item["over"]]
        lines.append(f"\u2022 {title(check_id)}: {', '.join(parts)}")
    return "\n".join(lines)


def apply(todo: dict, modules, config, history, logger):
    """Clear everything in `todo`. One check failing is logged and does not stop the others.
    Returns (done, failed) as lists of check ids."""
    done, failed = [], []
    for check_id, item in todo.items():
        try:
            if item["ack"]:
                for line in modules[check_id].acknowledge(config):
                    logger.info(f"Acknowledged {check_id}: {line}")
            if history:
                reviewed = history.review_rows(item["rows"])
                if reviewed:
                    logger.info(f"Findings history reviewed: {check_id} x{reviewed}" + (f", {len(item['over'])} of them FAIL or ERROR that are over" if item["over"] else ""))
        except Exception as e:  # a failing check must not stop the rest of the batch
            logger.error(f"Acknowledge all: not saved for {check_id}: {e}")
            failed.append(check_id)
            continue
        done.append(check_id)
    logger.info(f"Acknowledge all: {len(done)} done, {len(failed)} failed")
    return done, failed
