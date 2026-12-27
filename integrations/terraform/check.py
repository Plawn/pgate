"""Recheck the reviewed bytes at apply time, then parse with the pinned CLI on PATH."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

policy = Path(os.environ["PYLE_POLICY"]).read_bytes()
if hashlib.sha256(policy).hexdigest() != os.environ["PYLE_APPROVED"]:
    raise SystemExit("Policy changed after planning")
with tempfile.TemporaryDirectory() as work:
    frozen = Path(work) / "policy.yaml"
    frozen.write_bytes(policy)
    cases = Path(os.environ["PYLE_CASES"]).read_bytes()
    if hashlib.sha256(cases).hexdigest() != os.environ["PYLE_CASES_SHA256"]:
        raise SystemExit("Test cases changed after planning")
    tests = Path(work) / "cases.yaml"
    tests.write_bytes(cases)
    subprocess.run(["pyle", "--json", "policy", "test", frozen, tests],
                   stdout=subprocess.DEVNULL, check=True)
