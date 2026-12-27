"""Exercise the release check without publishing or installing anything."""

import io
import runpy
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
    for arch in ("aarch64", "x86_64"):
        for os in ("unknown-linux-musl", "apple-darwin"):
            with tarfile.open(dist / f"pyle-v1-{arch}-{os}.tar.gz", "w:gz") as archive:
                binaries = ["pyle", "pyle-agent"]
                if os == "apple-darwin":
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
    signed = dist / "pyle-v1-universal-apple-darwin.pkg"
    unsigned = dist / "pyle-v1-universal-apple-darwin-unsigned.pkg"
    signed.write_bytes(b"x")
    check(dist, "v1")
    unsigned.write_bytes(b"x")
    must_fail(dist)
    signed.unlink()
    check(dist, "v1")
    with zipfile.ZipFile(windows, "a") as archive:
        archive.writestr("pgate.exe", b"x")
    must_fail(dist)
