"""Database layer for vulnwatch: SQLite (default) or PostgreSQL.

Set VULNWATCH_DATABASE_URL=postgresql://user:pass@host/db to use PostgreSQL.
Code writes SQL with "?" placeholders and portable syntax (ON CONFLICT upserts);
for PostgreSQL the placeholders become %s and LIKE becomes ILIKE (SQLite LIKE is
case-insensitive, PostgreSQL LIKE is not).
"""
import os
import sqlite3
import threading
import time

DATABASE_URL = os.environ.get("VULNWATCH_DATABASE_URL", "").strip()


def is_pg():
    return DATABASE_URL.startswith(("postgres://", "postgresql://"))


SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS alerts (
    cve_id TEXT, kind TEXT, rule TEXT, score {real}, sent_at TEXT,
    PRIMARY KEY (cve_id, kind));
CREATE TABLE IF NOT EXISTS kev (cve_id TEXT PRIMARY KEY, date_added TEXT, info TEXT);
CREATE TABLE IF NOT EXISTS pending (cve_id TEXT PRIMARY KEY, tries INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS cves (
    cve_id TEXT PRIMARY KEY, state TEXT, published TEXT, updated TEXT, cna TEXT,
    title TEXT, description TEXT, score {real}, severity TEXT, vector TEXT,
    cwes TEXT, products TEXT, refs TEXT, rule TEXT, epss {real}, epss_pct {real});
CREATE INDEX IF NOT EXISTS ix_cves_published ON cves(published);
CREATE INDEX IF NOT EXISTS ix_cves_updated ON cves(updated);
CREATE INDEX IF NOT EXISTS ix_cves_rule ON cves(rule);
CREATE TABLE IF NOT EXISTS products (
    vendor TEXT, product TEXT, cve_id TEXT, PRIMARY KEY (vendor, product, cve_id));
CREATE INDEX IF NOT EXISTS ix_products_cve ON products(cve_id);
CREATE TABLE IF NOT EXISTS rules (id {serial}, pos INTEGER, body TEXT);
CREATE TABLE IF NOT EXISTS users (
    email TEXT PRIMARY KEY, name TEXT, role TEXT DEFAULT 'member', active INTEGER DEFAULT 1,
    created_at TEXT, last_login TEXT);
CREATE TABLE IF NOT EXISTS channels (
    id {serial}, kind TEXT, name TEXT, url TEXT,
    min_tier TEXT DEFAULT 'WARNING', enabled INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS clients (
    id {serial}, name TEXT, to_emails TEXT, cc_emails TEXT, notes TEXT,
    active INTEGER DEFAULT 1, created_at TEXT);
CREATE TABLE IF NOT EXISTS assets (
    id {serial}, client_id INTEGER, kind TEXT, name TEXT, detail TEXT, rules TEXT, created_at TEXT);
CREATE INDEX IF NOT EXISTS ix_assets_client ON assets(client_id);
CREATE TABLE IF NOT EXISTS client_mails (
    id {serial}, client_id INTEGER, client_name TEXT, cve_id TEXT, status TEXT DEFAULT 'draft',
    subject TEXT, body TEXT, to_emails TEXT, cc_emails TEXT, assets TEXT, rule TEXT, score {real},
    created_at TEXT, sent_at TEXT, sent_by TEXT, error TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS ux_client_mails ON client_mails(client_id, cve_id);
CREATE INDEX IF NOT EXISTS ix_client_mails_status ON client_mails(status);
"""


def schema_statements():
    if is_pg():
        sql = SCHEMA.format(real="DOUBLE PRECISION", serial="SERIAL PRIMARY KEY")
    else:
        sql = SCHEMA.format(real="REAL", serial="INTEGER PRIMARY KEY AUTOINCREMENT")
    return [s.strip() for s in sql.split(";") if s.strip()]


class Row:
    """Row usable as r[0], r["name"] and dict(r), like sqlite3.Row."""
    __slots__ = ("_names", "_values", "_index")

    def __init__(self, names, values):
        self._names, self._values = names, values
        self._index = {n: i for i, n in enumerate(names)}

    def __getitem__(self, k):
        return self._values[self._index[k]] if isinstance(k, str) else self._values[k]

    def __iter__(self):
        return iter(self._values)

    def __len__(self):
        return len(self._values)

    def keys(self):
        return list(self._names)


def _row_factory(cursor):
    names = [d.name for d in cursor.description] if cursor.description else []
    return lambda values: Row(names, values)


def _pg_sql(sql):
    return sql.replace("%", "%%").replace("?", "%s").replace(" LIKE ", " ILIKE ")


# Idle PostgreSQL connections kept for reuse: opening one costs more than most dashboard queries.
_POOL, _POOL_LOCK = [], threading.Lock()
POOL_SIZE, POOL_IDLE = 8, 60  # connections kept, seconds one may sit idle before it is dropped


def _pool_get():
    """A healthy idle connection, or None."""
    while True:
        with _POOL_LOCK:
            if not _POOL:
                return None
            c, since = _POOL.pop()
        if time.monotonic() - since < POOL_IDLE:
            try:  # the database may have restarted since
                c.execute("SELECT 1")
                c.rollback()
                return c
            except Exception:
                pass
        c.close()


def _pool_put(c):
    from psycopg.pq import TransactionStatus
    if not c.closed and c.info.transaction_status == TransactionStatus.IDLE:
        with _POOL_LOCK:
            if len(_POOL) < POOL_SIZE:
                _POOL.append((c, time.monotonic()))
                return
    c.close()


class PGConnection:
    def __init__(self, url):
        import psycopg  # only needed in PostgreSQL mode
        self.c = _pool_get() or psycopg.connect(url, row_factory=_row_factory)

    def execute(self, sql, args=()):
        cur = self.c.cursor()
        cur.execute(_pg_sql(sql), tuple(args) if args else None)
        return cur

    def executemany(self, sql, seq):
        seq = [tuple(s) for s in seq]
        cur = self.c.cursor()
        if seq:
            cur.executemany(_pg_sql(sql), seq)
        return cur

    def commit(self):
        self.c.commit()

    def rollback(self):
        self.c.rollback()

    def close(self):
        self.c.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            if exc_type:
                self.c.rollback()
            else:
                self.c.commit()
        finally:
            _pool_put(self.c)


def connect(sqlite_path, rows=False):
    """Open the configured database. rows=True gives name-addressable rows on SQLite too."""
    if is_pg():
        return PGConnection(DATABASE_URL)
    c = sqlite3.connect(sqlite_path, timeout=30)
    if rows:
        c.row_factory = sqlite3.Row
    return c


def lock_cves(conn):
    """Let one writer at a time change many rows of cves; released at commit or rollback.
    Without it two bulk updates lock the same rows in a different order and PostgreSQL reports a deadlock.
    On SQLite it takes the write lock up front, so a read before the first write sees the latest data."""
    if is_pg():
        conn.execute("SELECT pg_advisory_xact_lock(7683001)")
    elif not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")


def init_schema(conn):
    if not is_pg():
        conn.execute("PRAGMA journal_mode=WAL")
    for s in schema_statements():
        conn.execute(s)
    if is_pg():
        conn.execute("ALTER TABLE kev ADD COLUMN IF NOT EXISTS info TEXT")
        conn.execute("ALTER TABLE cves ADD COLUMN IF NOT EXISTS score_src TEXT")  # 'nvd', or NULL = the CVE record itself
        # newest first, the default order of the CVE list (SQLite has no NULLS LAST in an index)
        conn.execute("CREATE INDEX IF NOT EXISTS ix_cves_latest ON cves(published DESC NULLS LAST) WHERE state='PUBLISHED'")
    else:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(kev)")}
        if "info" not in cols:
            conn.execute("ALTER TABLE kev ADD COLUMN info TEXT")
        if "score_src" not in {r[1] for r in conn.execute("PRAGMA table_info(cves)")}:
            conn.execute("ALTER TABLE cves ADD COLUMN score_src TEXT")
    conn.commit()
