"""Private, bounded local snapshots and candidate quarantine."""
from contextlib import closing, contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import stat
from threading import Lock
from time import time
from uuid import uuid4

from app.engines.learning import BINS, MAX_SAMPLE_LENGTH, Example, Snapshot, validate_snapshot

MAX_EXAMPLES = 64
MAX_CANDIDATES = 96
MAX_SNAPSHOTS = 5
CANDIDATE_INTERVAL = 10
MAX_STATE_BYTES = 2_000_000


class LearningStore:
    def __init__(self, directory: Path):
        self.directory = directory.resolve()
        self._lock = Lock()
        self._loaded = None
        self._active = Snapshot()

    def _protected(self, path: Path, directory: bool = False):
        info = path.lstat()
        kind = stat.S_ISDIR if directory else stat.S_ISREG
        if not kind(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("ShieldLearn storage must be private and owned by the service account.")
        return info

    @contextmanager
    def _connect(self, name: str, *, write: bool = False):
        path = self.directory / name
        if write:
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._protected(self.directory, directory=True)
            # O_EXCL gives a new database private permissions without changing process umask.
            try:
                os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
            except FileExistsError:
                pass
        self._protected(self.directory, directory=True)
        self._protected(path)
        uri = path.as_uri() + ("?mode=rw" if write else "?mode=ro")
        with closing(sqlite3.connect(uri, uri=True, timeout=0.2)) as db, db:
            yield db

    def snapshots(self) -> Snapshot:
        """Capture one immutable snapshot, retaining the last valid snapshot on a read failure."""
        with self._lock:
            try:
                path = self.directory / "snapshots.db"
                self._protected(self.directory, directory=True)
                info = self._protected(path)
                stamp = info.st_ino, info.st_mtime_ns, info.st_size
                if self._loaded != stamp:
                    with self._connect("snapshots.db") as db:
                        row = db.execute("SELECT version, examples FROM snapshots ORDER BY version DESC LIMIT 1").fetchone()
                    if row:
                        self._active = self._decode(*row)
                        self._loaded = stamp
            except (OSError, sqlite3.Error, ValueError, TypeError, RecursionError):
                pass
            return self._active

    @staticmethod
    def _decode(version: int, raw: str) -> Snapshot:
        if len(raw) > MAX_STATE_BYTES:
            raise ValueError("Snapshot exceeds the size limit.")
        examples = json.loads(raw)
        if not isinstance(examples, list) or len(examples) > MAX_EXAMPLES:
            raise ValueError("Invalid snapshot example list.")
        converted = []
        for record in examples:
            identifier, threat, values = record
            if (not isinstance(identifier, str) or len(identifier) != 32
                    or any(char not in "0123456789abcdef" for char in identifier) or type(threat) is not bool
                    or not isinstance(values, list) or not 1 <= len(values) <= BINS):
                raise ValueError("Invalid snapshot example.")
            vector = tuple((bucket, count) for bucket, count in values)
            if (any(type(bucket) is not int or type(count) is not int or not 0 <= bucket < BINS
                    or not 1 <= count <= MAX_SAMPLE_LENGTH * 8 for bucket, count in vector)
                    or tuple(sorted(set(bucket for bucket, _ in vector))) != tuple(bucket for bucket, _ in vector)):
                raise ValueError("Invalid feature vector.")
            converted.append(Example(identifier, threat, vector))
        return Snapshot(version, tuple(converted))

    def activate(self, additions: tuple[tuple[bool, tuple], ...] = (), *, rollback: int | None = None) -> Snapshot:
        if rollback is None and not 1 <= len(additions) <= 8:
            raise ValueError("Approve between one and eight examples per update.")
        if rollback is not None and additions:
            raise ValueError("Rollback cannot include new examples.")
        with self._connect("snapshots.db", write=True) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS snapshots (version INTEGER PRIMARY KEY, examples TEXT NOT NULL, created REAL NOT NULL)")
            old = db.execute("SELECT version, examples, created FROM snapshots ORDER BY version DESC LIMIT 1").fetchone()
            version = old[0] + 1 if old else 1
            if rollback is not None:
                row = db.execute("SELECT version, examples FROM snapshots WHERE version = ?", (rollback,)).fetchone()
                examples = list(self._decode(*row).examples) if row else []
                if not row and rollback != 0:
                    raise ValueError("Requested snapshot is no longer available.")
            else:
                if old and time() - old[2] < 1:
                    raise ValueError("Wait one second between learning updates.")
                examples = list(self._decode(old[0], old[1]).examples) if old else []
                known = {example.vector for example in examples}
                for threat, vector in additions:
                    if vector in known:
                        raise ValueError("Example duplicates an existing or submitted feature vector.")
                    examples.append(Example(uuid4().hex, threat, vector))
                    known.add(vector)
                if len(examples) > MAX_EXAMPLES:
                    raise ValueError("Verified example limit reached.")
            snapshot = Snapshot(version, tuple(examples))
            data = json.dumps([(item.id, item.threat, item.vector) for item in examples], separators=(",", ":"))
            snapshot = self._decode(version, data)
            validate_snapshot(snapshot)
            db.execute("INSERT INTO snapshots VALUES (?, ?, ?)", (version, data, time()))
            db.execute("DELETE FROM snapshots WHERE version <= ?", (version - MAX_SNAPSHOTS,))
        return snapshot

    @staticmethod
    def candidate_id(vector: tuple) -> str:
        return sha256(json.dumps(vector, separators=(",", ":")).encode()).hexdigest()

    def quarantine(self, vector: tuple) -> None:
        identifier = self.candidate_id(vector)
        with self._connect("quarantine.db", write=True) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS candidates (id TEXT PRIMARY KEY, features TEXT NOT NULL, created REAL NOT NULL)")
            latest = db.execute("SELECT MAX(created) FROM candidates").fetchone()[0]
            now = time()
            if latest is not None and now - latest < CANDIDATE_INTERVAL:
                return
            db.execute("INSERT OR IGNORE INTO candidates VALUES (?, ?, ?)", (identifier, json.dumps(vector), now))
            db.execute("DELETE FROM candidates WHERE id IN (SELECT id FROM candidates ORDER BY created DESC LIMIT -1 OFFSET ?)",
                       (MAX_CANDIDATES,))

    def candidates(self) -> list[tuple[str, float]]:
        try:
            with self._connect("quarantine.db") as db:
                return db.execute("SELECT id, created FROM candidates ORDER BY created DESC").fetchall()
        except FileNotFoundError:
            return []
