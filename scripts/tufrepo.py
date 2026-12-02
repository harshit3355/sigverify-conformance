#!/usr/bin/env python3
"""Builds a one-key TUF repository that serves trusted_root.json.

Kyverno's keyless path always fetches its Sigstore trust root over TUF, so the
fixture serves the local test CA through this repository instead of using the
public Sigstore root. Test use only: one throwaway key signs every role.

Usage: tufrepo.py <trusted_root.json> <out-dir>
"""
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from securesystemslib.signer import CryptoSigner
from tuf.api.metadata import Metadata, Root, Snapshot, TargetFile, Targets, Timestamp
from tuf.api.serialization.json import JSONSerializer

src, out = Path(sys.argv[1]), Path(sys.argv[2])
(out / "targets").mkdir(parents=True, exist_ok=True)
expires = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(days=7)
signer = CryptoSigner.generate_ed25519()

targets = Metadata(Targets(expires=expires))
target = TargetFile.from_file("trusted_root.json", str(src))
targets.signed.targets[target.path] = target
for digest in target.hashes.values():  # consistent snapshots: targets/<hash>.<name>
    shutil.copy(src, out / "targets" / f"{digest}.{target.path}")

root = Metadata(Root(expires=expires, consistent_snapshot=True))
for role in ("root", "targets", "snapshot", "timestamp"):
    root.signed.add_key(signer.public_key, role)

ser = JSONSerializer(compact=False)
for md, name in (
    (root, "1.root.json"),
    (targets, "1.targets.json"),
    (Metadata(Snapshot(expires=expires)), "1.snapshot.json"),
    (Metadata(Timestamp(expires=expires)), "timestamp.json"),
):
    md.sign(signer)
    md.to_file(str(out / name), ser)
shutil.copy(out / "1.root.json", out / "root.json")
