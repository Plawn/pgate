"""Run a transient, loopback-only Pyle against the dev Compose services."""
import json
from pathlib import Path
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
metadata = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--locked", "--format-version=1", "--no-deps"], cwd=ROOT))
server = Path(metadata["target_directory"]) / "debug" / "pyled"
with tempfile.TemporaryDirectory(prefix="pyle-browser-") as directory:
    work = Path(directory)
    source = (ROOT / "crates/pyle-proxy/application.yaml").read_text()
    local = (source.replace("host: 0.0.0.0", "host: 127.0.0.1")
             .replace("port: 8080", "port: 18080")
             .replace("0.0.0.0:6432", "127.0.0.1:16432")
             .replace("../../dev/certs/", str(ROOT / "dev/certs") + "/"))
    (work / "application.yaml").write_text(local)
    subprocess.run([server, "ca", "init", "--cert", "ca.crt", "--key", "ca.key"],
                   check=True, cwd=work)
    environment = {
        "PYLE_CA_CERT": str(work / "ca.crt"), "PYLE_CA_KEY": str(work / "ca.key"),
        "PYLE_KEYCLOAK_SYNC_SECRET": "",
        "PYLE_STORE_URL": "postgres://pyle:pyle@localhost:5442/pyle",
    }
    process = subprocess.Popen([server], cwd=work, env=environment)
    try:
        for _ in range(120):
            if process.poll() is not None:
                raise RuntimeError("local pyled exited during startup")
            try:
                with urllib.request.urlopen("http://127.0.0.1:18080/readyz", timeout=1) as response:
                    if response.status == 200:
                        break
            except (urllib.error.URLError, TimeoutError):
                time.sleep(0.25)
        else:
            raise TimeoutError("local pyled did not become ready")
        subprocess.run(["node", "browser.mjs"], cwd=ROOT / "console", check=True)
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
