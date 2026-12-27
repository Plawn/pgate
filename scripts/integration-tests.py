"""Run an explicit group of ignored Rust integration tests against an isolated stack."""
import argparse
import json
import os
import shutil
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
PLAN = ROOT / "tests" / "integration-plan.txt"


def binaries():
    output = subprocess.check_output(
        ["cargo", "test", "--locked", "-p", "pyle-proxy", "--tests", "--no-run",
         "--message-format=json-render-diagnostics"], cwd=ROOT, text=True)
    for artifact in map(json.loads, output.splitlines()):
        if (artifact["reason"] == "compiler-artifact" and artifact["executable"]
                and "test" in artifact["target"]["kind"]):
            yield artifact["target"]["name"], artifact["executable"]


def inventory(executables):
    found = set()
    for suite, binary in executables.items():
        listing = subprocess.check_output(
            [binary, "--ignored", "--list"], cwd=ROOT / "crates/pyle-proxy", text=True)
        for line in listing.splitlines():
            if line.endswith(": test"):
                found.add(f"{suite}::{line.removesuffix(': test')}")
    return found


def require_environment(group):
    required = {
        "devices": ["PYLE_TEST_STORE_URL"],
        "mysql": ["PYLE_MYSQL_PORT", "PYLE_TEST_CLI"],
        "engines": ["PYLE_CLICKHOUSE_PORT", "PYLE_DORIS_PORT", "PYLE_NATIVE_PORT", "PYLE_TEST_CLI"],
    }
    missing = [key for key in required.get(group, ()) if not os.environ.get(key)]
    if group == "compose" and not shutil.which("psql"):
        missing.append("psql")
    if missing:
        sys.exit("Missing prerequisites: " + ", ".join(missing))


def publish(group, plan, failures):
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary:
        return
    with open(summary, "a", encoding="utf-8") as report:
        print(f"## Integration tests — {group}\n", file=report)
        print("| Suite and test | Job | Result |\n|---|---|---|", file=report)
        for name, assigned in sorted(plan.items()):
            status = "ignored in this job"
            if assigned == group:
                status = "failed" if name in failures else "passed"
            print(f"| `{name}` | {assigned} | {status} |", file=report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("group", choices=["inventory", "compose", "capacity", "devices", "engines", "mysql", "openssh"])
    group = parser.parse_args().group
    require_environment(group)
    plan = {}
    for line in PLAN.read_text().splitlines():
        job, name = line.split()
        if job not in ("compose", "capacity", "devices", "engines", "mysql", "openssh") or name in plan:
            sys.exit(f"Invalid integration plan entry: {line}")
        plan[name] = job
    executables = dict(binaries())
    found = inventory(executables)
    if found != plan.keys():
        sys.exit(f"Missing tests: {sorted(plan.keys() - found)}\nUnassigned tests: {sorted(found - plan.keys())}")
    if group == "inventory":
        print(PLAN.read_text())
        return
    selected = sorted(name for name in found if plan[name] == group)
    if not selected:
        sys.exit(f"No tests assigned to {group}")
    failures = []
    for name in selected:
        suite, case = name.split("::", 1)
        print(f"Running {name}", flush=True)
        result = subprocess.run([executables[suite], "--ignored", "--exact", case],
                                text=True, stdout=subprocess.PIPE,
                                cwd=ROOT / "crates/pyle-proxy")
        print(result.stdout, flush=True)
        if result.returncode or f"test {case} ... ok" not in result.stdout.splitlines():
            failures.append(name)
    publish(group, plan, failures)
    print(f"{group}: {len(selected)} expected, {len(selected)-len(failures)} passed")
    if failures:
        sys.exit(f"Failed: {failures}")


if __name__ == "__main__":
    main()
