"""SQLite backing store for auth state: users, refresh tokens, API keys.

Replaces the old users.json / api_keys.json files. One database file
($CSPM_DATA_DIR/cspm.db, default Backend/data/cspm.db) holds every table, so
users and their API keys stay consistent under a single set of foreign keys.

Concurrency: a single connection is shared by every request thread
(check_same_thread=False) and all reads/writes run under a re-entrant lock;
WAL mode keeps readers from blocking the writer. This is sized for the
single-process uvicorn deployment this app uses.
"""

from __future__ import annotations

import os
import sqlite3
import threading
from pathlib import Path

DATA_DIR = Path(os.getenv("CSPM_DATA_DIR") or (Path(__file__).parent / "data"))
DB_PATH = DATA_DIR / "cspm.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            TEXT PRIMARY KEY,
    username_key  TEXT NOT NULL UNIQUE,
    username      TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'user',
    created_at    TEXT,
    last_login    TEXT
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    jti        TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    hash       TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_refresh_user ON refresh_tokens(user_id);

CREATE TABLE IF NOT EXISTS api_keys (
    id                 TEXT PRIMARY KEY,
    user_id            TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name               TEXT NOT NULL,
    hash               TEXT NOT NULL UNIQUE,
    created_at         TEXT,
    expires_at         INTEGER,
    last_used_at       TEXT,
    last_used_at_epoch INTEGER,
    revoked            INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(hash);
CREATE INDEX IF NOT EXISTS idx_api_keys_user ON api_keys(user_id);
"""


class Database:
    """A lazily-opened SQLite database guarded by a re-entrant lock."""

    def __init__(self, path=None):
        self.path = Path(path) if path is not None else Path(DB_PATH)
        self._lock = threading.RLock()
        self._conn = None

    # -- connection -------------------------------------------------------

    def conn(self) -> sqlite3.Connection:
        with self._lock:
            if self._conn is None:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                c = sqlite3.connect(self.path, check_same_thread=False)
                c.row_factory = sqlite3.Row
                c.execute("PRAGMA journal_mode=WAL")
                c.execute("PRAGMA foreign_keys=ON")
                c.executescript(SCHEMA)
                c.commit()
                self._conn = c
                self._lock_down()
            return self._conn

    def _lock_down(self) -> None:
        """Owner-only on the db and its -wal/-shm sidecars: password and key
        hashes live here, matching the 0600 users.json / api_keys.json files
        this database replaces."""
        for p in (self.path,
                  Path(str(self.path) + "-wal"),
                  Path(str(self.path) + "-shm")):
            try:
                os.chmod(p, 0o600)
            except FileNotFoundError:
                pass

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    # -- helpers ----------------------------------------------------------

    def execute(self, sql: str, params=()) -> sqlite3.Cursor:
        """Run a write statement and commit it."""
        with self._lock:
            conn = self.conn()
            cur = conn.execute(sql, params)
            conn.commit()
            self._lock_down()  # the first write may have created -wal/-shm
            return cur

    def query(self, sql: str, params=()) -> list[sqlite3.Row]:
        with self._lock:
            return self.conn().execute(sql, params).fetchall()

    def query_one(self, sql: str, params=()) -> sqlite3.Row | None:
        with self._lock:
            return self.conn().execute(sql, params).fetchone()
