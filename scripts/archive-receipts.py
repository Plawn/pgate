"""Upload closed, verified Pyle journals to an Object Lock bucket. Never delete locally."""

import argparse
import base64
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, ClientError


def archive(client, args, source, public_key):
    # The proxy may still be appending. Verify and upload the same private snapshot.
    if source.is_symlink() or not source.is_file():
        raise ValueError("not a regular journal")
    with tempfile.TemporaryDirectory() as work:
        snapshot = Path(work) / "journal.audit"
        shutil.copyfile(source, snapshot)
        result = subprocess.run(
            [args.pyle, "--json", "audit", "verify", str(snapshot), "--public-key", public_key],
            check=True, capture_output=True, timeout=120,
        )
        summary = json.loads(result.stdout)
        session = summary["session"]
        if (summary["version"] != 1 or not re.fullmatch(r"[a-zA-Z0-9_-]+", session)
                or source.name != f"{session}.audit"):
            raise ValueError("unexpected verifier output or session mismatch")
        key = f"receipts/v1/{session}.audit"
        target = dict(Bucket=args.bucket, Key=key)
        try:
            with snapshot.open("rb") as body:
                stored = client.put_object(
                    **target, Body=body, IfNoneMatch="*", ChecksumSHA256=summary["sha256"],
                    ObjectLockMode=args.mode,
                    ObjectLockRetainUntilDate=datetime.now(timezone.utc) + timedelta(days=args.days),
                )
            version = stored.get("VersionId")
            status = "created"
        except ClientError as error:
            if error.response["ResponseMetadata"]["HTTPStatusCode"] != 412:
                raise
            # A prior run may have lost the response after writing the object.
            version = client.head_object(**target).get("VersionId")
            status = "existing"

        if not version or version == "null":
            raise ValueError("archive did not return a version id")
        saved = client.get_object(**target, VersionId=version)
        body = saved["Body"]
        try:
            if saved["ContentLength"] != snapshot.stat().st_size:
                raise ValueError("different size in archive")
            digest = hashlib.file_digest(body, "sha256").digest()
        finally:
            body.close()
        if base64.b64encode(digest).decode() != summary["sha256"]:
            raise ValueError("archive digest mismatch")
        until = saved.get("ObjectLockRetainUntilDate")
        # A retry checks the original retention period, without extending it.
        minimum = saved["LastModified"] + timedelta(days=args.days, seconds=-5)
        if (saved.get("ObjectLockMode") != args.mode or not until or until < minimum
                or until <= datetime.now(timezone.utc)):
            raise ValueError("archive retention missing, insufficient or expired")
        return dict(summary, bucket=args.bucket, key=key, object_version=version,
                    mode=args.mode, retain_until=until.isoformat(), status=status)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bucket", required=True)
    parser.add_argument("--public-key-file", type=Path, required=True)
    parser.add_argument("--mode", choices=["GOVERNANCE", "COMPLIANCE"], required=True)
    parser.add_argument("--days", type=int, required=True)
    parser.add_argument("--pyle", default="pyle")
    parser.add_argument("journals", type=Path, nargs="+")
    args = parser.parse_args()
    if not 1 <= args.days <= 36500:
        parser.error("--days must be in 1..36500")
    public_key = args.public_key_file.read_text().strip()
    client = boto3.client("s3")
    failed = False
    for source in args.journals:
        try:
            print(json.dumps(archive(client, args, source, public_key)), flush=True)
        except (BotoCoreError, ClientError, OSError, ValueError, subprocess.SubprocessError) as exc:
            # Do not log request headers, endpoints, or journal contents.
            reason = str(exc) if type(exc) is ValueError else type(exc).__name__
            if isinstance(exc, ClientError):
                reason = exc.response["Error"]["Code"]
            if isinstance(exc, subprocess.CalledProcessError):
                reason = "journal verification failed"
            print(json.dumps({"journal": source.name, "error": reason}), file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
