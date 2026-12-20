#!/usr/bin/env python3
"""Print a SHA-256 of the working tree (tracked + untracked, non-ignored files).

scripts/check.sh stores it after a full pass; the commit guard compares it, so
"the gate passed on exactly this code" is checked, not remembered. Staging and
committing do not change the hash; editing, adding or deleting a file does.
"""
import hashlib
import os
import subprocess
import sys

root = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
listed = subprocess.run(
    ["git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
    check=True, capture_output=True,
).stdout
total = hashlib.sha256()
for rel in sorted({p for p in listed.split(b"\0") if p}):
    path = os.path.join(os.fsencode(root), rel)
    if os.path.islink(path):
        kind, digest = b"l", hashlib.sha256(os.readlink(path)).digest()
    elif os.path.isfile(path):
        with open(path, "rb") as f:
            digest = hashlib.file_digest(f, "sha256").digest() if hasattr(hashlib, "file_digest") \
                else hashlib.sha256(f.read()).digest()
        kind = b"x" if os.access(path, os.X_OK) else b"f"
    else:
        continue  # deleted, or not a regular file
    total.update(kind + rel + b"\0" + digest)
print(total.hexdigest())
