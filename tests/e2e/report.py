#!/usr/bin/env python3
"""Turns the results of run.sh into the report (Markdown) and the exit status.

    report.py results.tsv report.md
"""
import sys
from collections import OrderedDict

SCENARIOS = ["simple", "prepared", "transaction", "copy", "notify", "cancel"]
EXTRA = {"psql": ["dump_restore"]}
MARK = {"ok": "yes", "fail": "**NO**", "skip": "n/a", None: "**missing**"}


def main(results_path, report_path):
    rows = []
    with open(results_path) as lines:
        for line in lines:
            parts = line.rstrip("\n").split("\t")
            rows.append((parts + [""] * 5)[:5])

    clients = OrderedDict()
    for client, mode, scenario, status, detail in rows:
        if client not in ("security", "load"):
            clients.setdefault(client, {})[(mode, scenario)] = (status, detail)

    failures, notes = [], []
    out = ["# pgate end-to-end report", ""]
    for mode, title in (("direct", "Straight to pgated (mTLS)"), ("tunnel", "Through `pgate db proxy`")):
        columns = SCENARIOS + ["dump_restore"]
        out += [f"## {title}", "", "| client | " + " | ".join(columns) + " |", "|---|" + "---|" * len(columns)]
        for client, seen in clients.items():
            cells = []
            for scenario in columns:
                expected = scenario in SCENARIOS or scenario in EXTRA.get(client, [])
                status, detail = seen.get((mode, scenario), (None, ""))
                if not expected and status is None:
                    cells.append("")
                    continue
                cells.append(MARK.get(status, status))
                if status == "skip":
                    notes.append(f"- {client}, {scenario}: {detail}")
                elif status != "ok":
                    failures.append(f"{client} ({mode}) {scenario}: {detail or 'no result'}")
            for (m, scenario), (status, detail) in seen.items():
                if m == mode and scenario not in columns and status != "ok":
                    failures.append(f"{client} ({mode}) {scenario}: {detail}")
            out.append(f"| {client} | " + " | ".join(cells) + " |")
        out.append("")
    if notes:
        out += ["Not applicable:", ""] + sorted(set(notes)) + [""]

    for section, title in (("security", "Refusals"), ("load", "Load (pgbench -S)")):
        mine = [row for row in rows if row[0] == section]
        if not mine:
            continue
        out += [f"## {title}", "", "| scenario | result | detail |", "|---|---|---|"]
        for _, mode, scenario, status, detail in mine:
            out.append(f"| {scenario} | {MARK.get(status, status)} | {detail.replace('|', '/')} |")
            if status != "ok":
                failures.append(f"{section} {scenario}: {detail}")
        out.append("")

    if failures:
        out += ["## Failures", ""] + [f"- {failure}" for failure in failures] + [""]
    with open(report_path, "w") as report:
        report.write("\n".join(out))
    print("\n".join(out))
    if not rows:
        print("no result at all", file=sys.stderr)
        return 1
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
