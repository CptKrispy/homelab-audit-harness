"""The risk register: findings the owner looked at and chose to live with.

An accepted finding is still reported, marked with who accepted it, why, and when to look
again. After the review date it counts as unaccepted until someone renews it. An entry
without a reason or a review date is refused: "accepted forever, no reason" is how risks
get forgotten.

An entry may list what it covers (the finding's details, such as "sshd tcp/22"). Then
anything new in the finding breaks the acceptance, so accepting today's list never quietly
accepts tomorrow's additions.
"""
import tomllib
from datetime import date
from pathlib import Path

REQUIRED = ("id", "why", "by", "accepted", "review")


def load(path):
    """Return (entries, problems). A missing file is an empty register."""
    path = Path(path).expanduser()
    if not path.exists():
        return [], []
    with open(path, "rb") as handle:
        entries = tomllib.load(handle).get("accepted", [])
    good, problems = [], []
    for number, entry in enumerate(entries, 1):
        missing = [k for k in REQUIRED if k not in entry]
        dates_ok = all(isinstance(entry.get(k), date) for k in ("accepted", "review"))
        if missing or not dates_ok:
            problems.append(f"entry {number} ({entry.get('id', 'no id')}): "
                            + (f"missing {', '.join(missing)}" if missing
                               else "accepted and review must be dates, like 2027-06-20"))
        else:
            good.append(entry)
    return good, problems


def apply(findings, entries, problems, today):
    """Mark accepted findings in place. Returns the register summary for the report."""
    by_id = {entry["id"]: entry for entry in entries}
    summary = {"accepted": [], "review_due": [], "outgrown": [], "not_found": [],
               "problems": problems}
    present = set()
    for finding in findings:
        entry = by_id.get(finding["id"])
        if not entry:
            continue
        present.add(finding["id"])
        marked = {"why": entry["why"], "by": entry["by"],
                  "accepted": entry["accepted"].isoformat(), "review": entry["review"].isoformat()}
        covers = entry.get("covers")
        new = sorted(set(finding["details"]) - set(covers)) if covers is not None else []
        if new:
            finding["acceptance_outgrown"] = marked | {"not_covered": new}
            summary["outgrown"].append(finding["id"])
        elif entry["review"] < today:
            finding["acceptance_expired"] = marked
            summary["review_due"].append(finding["id"])
        else:
            finding["accepted"] = marked
            summary["accepted"].append(finding["id"])
    # An entry for something no longer found is a candidate for removal, not an error.
    summary["not_found"] = sorted(set(by_id) - present)
    return summary
