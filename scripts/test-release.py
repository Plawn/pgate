"""Exercise the release check without publishing or installing anything."""

import io
import os
import runpy
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path

check = runpy.run_path(str(Path(__file__).with_name("check-release.py")))["check"]


def must_fail(directory):
    try:
        check(directory, "v1")
    except ValueError:
        return
    raise AssertionError("Invalid distribution passed the release check")


with tempfile.TemporaryDirectory() as work:
    dist = Path(work)
    for target in ("aarch64-unknown-linux-musl", "x86_64-unknown-linux-musl", "aarch64-apple-darwin"):
        with tarfile.open(dist / f"pyle-v1-{target}.tar.gz", "w:gz") as archive:
            binaries = ["pyle", "pyle-agent"]
            if target == "aarch64-apple-darwin":
                binaries.append("pyle-session")
            for name in binaries:
                info = tarfile.TarInfo(name)
                info.mode, info.size = 0o755, 1
                archive.addfile(info, io.BytesIO(b"x"))
    windows = dist / "pyle-v1-x86_64-pc-windows-msvc.zip"
    with zipfile.ZipFile(windows, "w") as archive:
        for name in ["pyle.exe", "pyle-agent.exe", "pyle-session.exe"]:
            archive.writestr(name, b"x")
    must_fail(dist)
    signed = dist / "pyle-v1-aarch64-apple-darwin.pkg"
    unsigned = dist / "pyle-v1-aarch64-apple-darwin-unsigned.pkg"
    signed.write_bytes(b"x")
    check(dist, "v1")
    unsigned.write_bytes(b"x")
    must_fail(dist)
    signed.unlink()
    check(dist, "v1")
    legacy = dist / "pyle-v1-universal-apple-darwin-unsigned.pkg"
    unsigned.rename(legacy)
    must_fail(dist)
    legacy.rename(unsigned)
    intel = dist / "pyle-v1-x86_64-apple-darwin.tar.gz"
    intel.write_bytes((dist / "pyle-v1-aarch64-apple-darwin.tar.gz").read_bytes())
    must_fail(dist)
    intel.unlink()
    with zipfile.ZipFile(windows, "a") as archive:
        archive.writestr("pgate.exe", b"x")
    must_fail(dist)


# Stop at the first download and check which archive the installer chose.
with tempfile.TemporaryDirectory() as work:
    directory = Path(work)
    for command, body in {
        "uname": 'if [ "$1" = -s ]; then echo "$SYSTEM"; else echo "$ARCH"; fi',
        "sysctl": 'echo "$TRANSLATED"',
        "curl": 'echo "$4"; exit 1',
    }.items():
        stub = directory / command
        stub.write_text("#!/bin/sh\n" + body + "\n")
        stub.chmod(0o755)
    for system, arch, translated, target in [
        ("Darwin", "arm64", "0", "aarch64-apple-darwin"),
        ("Darwin", "x86_64", "1", "aarch64-apple-darwin"),
        ("Darwin", "x86_64", "0", None),
        ("Linux", "x86_64", "0", "x86_64-unknown-linux-musl"),
        ("Linux", "aarch64", "0", "aarch64-unknown-linux-musl"),
    ]:
        result = subprocess.run(
            ["sh", Path(__file__).resolve().parents[1] / "install.sh"],
            env=dict(os.environ, PATH=work + ":" + os.environ["PATH"], SYSTEM=system,
                     ARCH=arch, TRANSLATED=translated, PYLE_VERSION="v1"),
            capture_output=True, text=True,
        )
        assert result.returncode == 1
        if target is None:
            assert "Intel Macs are unsupported" in result.stderr and not result.stdout
        else:
            assert result.stdout.endswith(f"/v1/pyle-v1-{target}.tar.gz\n"), result
