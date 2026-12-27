"""Exercise the real verifier against the disposable Compose MinIO service."""

import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from uuid import uuid4

import boto3


def journal(directory, session):
    key = directory / "test.key"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key], check=True)
    public = subprocess.check_output(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"])
    (directory / "audit.pub").write_bytes(base64.b64encode(public[-32:]))
    path = directory / f"{session}.audit"
    previous = ""
    with path.open("wb") as out:
        for index, event in enumerate([
            dict(type="open", subject="test", database="demo", role="ro"),
            dict(type="close", reason="done"),
        ]):
            payload = json.dumps(dict(schema="pyle.audit.pg.v1", session=session,
                                      sequence=index, previous=previous, time_ms=index, event=event))
            message = directory / "message"
            message.write_text(payload)
            signed = subprocess.check_output(
                ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", message]
            )
            previous = base64.b64encode(signed).decode()
            out.write(f"{previous} {payload}\n".encode())
    return path


def test(directory):
    endpoint = "http://127.0.0.1:9002"
    bucket = "pyle-receipts-test"
    os.environ.update(AWS_ENDPOINT_URL_S3=endpoint, AWS_DEFAULT_REGION="us-east-1",
                      AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="false",
                      AWS_ACCESS_KEY_ID="minioadmin", AWS_SECRET_ACCESS_KEY="minioadmin")
    client = boto3.client("s3", endpoint_url=endpoint)
    session = str(uuid4())
    path = journal(directory, session)
    original = path.read_bytes()
    command = [sys.executable, Path(__file__).with_name("archive-receipts.py"),
               "--bucket", bucket, "--public-key-file", directory / "audit.pub",
               "--pyle", sys.argv[1], "--mode", "GOVERNANCE", "--days", "1", path]
    def rejected(expected, args=command):
        run = subprocess.run(args, capture_output=True)
        if run.returncode != 1 or json.loads(run.stderr)["error"] != expected:
            raise RuntimeError(f"expected {expected!r}, received {run.stderr!r}")

    path.write_bytes(original.splitlines(keepends=True)[0])
    rejected("journal verification failed")
    path.write_bytes(original.replace(b'"demo"', b'"fake"'))
    rejected("journal verification failed")
    assert client.list_objects_v2(Bucket=bucket, Prefix=f"receipts/v1/{session}")["KeyCount"] == 0
    path.write_bytes(original)
    first = json.loads(subprocess.check_output(command))
    second = json.loads(subprocess.check_output(command))
    assert first["status"] == "created" and second["status"] == "existing"
    assert first["object_version"] == second["object_version"]
    rejected("archive retention missing, insufficient or expired", command[:-2] + ["2", path])
    assert path.read_bytes() == original
    # Another valid journal for the same session cannot replace the first.
    journal(directory, session)
    rejected("archive digest mismatch")
    saved = client.get_object(Bucket=bucket, Key=first["key"])
    assert saved["VersionId"] == first["object_version"] and saved["Body"].read() == original
    print("Validated retention, retries, incomplete journals and session conflicts")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        test(Path(work))
