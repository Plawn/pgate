"""Check GitHub release filenames and archive members before signing provenance."""

import sys
import tarfile
import zipfile
from pathlib import Path


def check(directory: Path, tag: str) -> None:
    base = f"pyle-{tag}-"
    cli = ["pyle", "pyle-agent"]
    desktop = [*cli, "pyle-session"]
    expected = {base + "x86_64-pc-windows-msvc.zip": [x + ".exe" for x in desktop]}
    for arch in ("aarch64", "x86_64"):
        expected[f"{base}{arch}-unknown-linux-musl.tar.gz"] = cli
        expected[f"{base}{arch}-apple-darwin.tar.gz"] = desktop

    files = {path.name for path in directory.iterdir()}
    packages = {base + "universal-apple-darwin" + suffix for suffix in (".pkg", "-unsigned.pkg")}
    if len(files & packages) != 1 or files - packages != expected.keys():
        raise ValueError(f"Expected five archives and one universal package for {tag}, got {sorted(files)}")
    for name in files:
        path = directory / name
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError(f"Invalid release file: {name}")
        if name.endswith(".pkg"):
            continue
        if name.endswith(".zip"):
            with zipfile.ZipFile(path) as archive:
                members = archive.infolist()
                names = [entry.filename for entry in members]
                if any(entry.is_dir() or not entry.file_size for entry in members):
                    raise ValueError(f"Invalid binary in {name}")
        else:
            with tarfile.open(path, "r:gz") as archive:
                names = []
                for entry in archive:
                    if not (entry.isfile() and entry.size and entry.mode & 0o111):
                        raise ValueError(f"Invalid executable in {name}")
                    names.append(entry.name)
        if sorted(names) != sorted(expected[name]):
            raise ValueError(f"Unexpected contents of {name}: {names}")


if __name__ == "__main__":
    check(Path(sys.argv[1]), sys.argv[2])
