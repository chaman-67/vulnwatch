"""Copy a vulnwatch SQLite database into PostgreSQL (VULNWATCH_DATABASE_URL).

    VULNWATCH_DATABASE_URL=postgresql://... python3 migrate_sqlite_to_pg.py /data/vulnwatch.db

Refuses to run when the PostgreSQL tables already hold CVEs, unless --force
(which empties them first). The SQLite file is only read, never changed.
"""
import argparse
import os
import sqlite3
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dbcompat  # noqa: E402

TABLES = ["meta", "rules", "users", "channels", "kev", "pending", "alerts", "cves", "products"]
BATCH = 2000


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sqlite_path")
    ap.add_argument("--force", action="store_true", help="empty the PostgreSQL tables first")
    a = ap.parse_args()
    if not dbcompat.is_pg():
        sys.exit("set VULNWATCH_DATABASE_URL=postgresql://... first")
    src = sqlite3.connect(f"file:{a.sqlite_path}?mode=ro", uri=True)
    dst = dbcompat.connect(None)
    dbcompat.init_schema(dst)
    have = dst.execute("SELECT count(*) FROM cves").fetchone()[0]
    if have and not a.force:
        sys.exit(f"PostgreSQL already has {have} CVEs, rerun with --force to replace them")
    if a.force:
        dst.execute("TRUNCATE " + ", ".join(TABLES) + " RESTART IDENTITY")
    for t in TABLES:
        t0 = time.time()
        src_cols = [r[1] for r in src.execute(f"PRAGMA table_info({t})")]
        dst_cols = [r[0] for r in dst.execute(
            "SELECT column_name FROM information_schema.columns WHERE table_name=?", (t,))]
        cols = [c for c in src_cols if c in dst_cols]
        sql = f"INSERT INTO {t} ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})"
        cur = src.execute(f"SELECT {', '.join(cols)} FROM {t}")
        n = 0
        while True:
            rows = cur.fetchmany(BATCH)
            if not rows:
                break
            dst.executemany(sql, rows)
            n += len(rows)
        src_n = src.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
        dst_n = dst.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
        flag = "OK" if src_n == dst_n else "MISMATCH"
        print(f"{t:9} sqlite={src_n:>7} postgres={dst_n:>7} {flag} ({time.time() - t0:.1f}s)", flush=True)
        if flag != "OK":
            dst.rollback()
            sys.exit("row count mismatch, nothing committed")
    for t in ("rules", "channels"):  # move SERIAL counters past the copied ids
        dst.execute(f"SELECT setval(pg_get_serial_sequence('{t}', 'id'), COALESCE((SELECT max(id) FROM {t}), 0) + 1, false)")
    dst.commit()
    print("committed")


if __name__ == "__main__":
    main()
