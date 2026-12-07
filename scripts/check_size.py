"""Measure the current Git project files, including new, non-ignored files."""
from pathlib import Path
import subprocess

LIMIT = 10_000_000
root = Path(__file__).resolve().parents[1]
entries = subprocess.check_output(
    ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=root,
)
paths = {root / name.decode("utf-8") for name in entries.split(b"\0") if name}
files = [path for path in paths if path.is_file()]
size = sum(path.stat().st_size for path in files)
print(f"{len(files)} project files, {size:,} bytes. Limit: {LIMIT:,} bytes.")
raise SystemExit(size >= LIMIT)
