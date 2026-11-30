"""Fail CI before compiling when moonc is older than the contest minimum."""
import re
import subprocess

version = subprocess.check_output(["moonc", "-v"], text=True).strip()
match = re.search(r"v?(\d+)\.(\d+)\.(\d+)(?:-([^+\s]+))?", version)
if not match:
    raise SystemExit(f"Unrecognized moonc version: {version}")
major, minor, patch = map(int, match.group(1, 2, 3))
prerelease = match.group(4)
number = (major, minor, patch)
rc = re.fullmatch(r"rc[.-]?(\d+)", prerelease or "")
if number < (1, 0, 0) or (
    number == (1, 0, 0) and prerelease is not None
    and (rc is None or int(rc.group(1)) < 1)
):
    raise SystemExit(f"moonc >= 1.0.0-rc1 required, found {version}")
print(version)
