#!/usr/bin/env python3
"""Back up and migrate case DBs to the extended normalize() id scheme.

The app migrates each case DB transparently the first time it opens it (the
user_version-guarded _migrate_normalize_ids in core/persistencia), so you do NOT
have to run this. It exists for the cautious path: it makes a timestamped backup
of every case BEFORE touching it, runs the same migration, then verifies no
relation endpoint dangles -- and prints a report.

    python -m tools.migrate_normalize            # workspaces dir, backup + migrate
    python -m tools.migrate_normalize --dry-run  # only report what would change
    python -m tools.migrate_normalize /path/dir  # a specific directory

Safe to re-run: a DB already at the current schema version is reported and skipped.
"""
import argparse
import datetime
import glob
import os
import shutil
import sqlite3
import sys

# Run from the repo root so `core` imports; also works via `python -m tools...`.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.config import WORKSPACES_DIR
from core.persistencia import load_store, _SCHEMA_USER_VERSION


def _version(path):
    con = sqlite3.connect(path)
    try:
        return con.execute("PRAGMA user_version").fetchone()[0]
    finally:
        con.close()


def _dangling(path):
    """How many relation endpoints point at an entity id that does not exist."""
    con = sqlite3.connect(path)
    try:
        ids = {r[0] for r in con.execute("SELECT id FROM entities")}
        bad = 0
        for src, tgt in con.execute("SELECT source, target FROM relations"):
            bad += (src not in ids) + (tgt not in ids)
        return bad
    finally:
        con.close()


def _find_dbs(root):
    return sorted(glob.glob(os.path.join(root, '**', '*.db'), recursive=True))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('directory', nargs='?', default=WORKSPACES_DIR,
                    help=f'directory with case .db files (default: {WORKSPACES_DIR})')
    ap.add_argument('--dry-run', action='store_true',
                    help='report what would migrate; make no backup and no change')
    args = ap.parse_args(argv)

    if not os.path.isdir(args.directory):
        print(f"no such directory: {args.directory}")
        return 1
    dbs = _find_dbs(args.directory)
    if not dbs:
        print(f"no .db files under {args.directory}")
        return 0

    stamp = datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
    migrated = skipped = failed = 0
    for db in dbs:
        try:
            ver = _version(db)
        except sqlite3.Error as ex:
            print(f"  SKIP  {db}  (not a readable sqlite db: {ex})")
            failed += 1
            continue
        if ver >= _SCHEMA_USER_VERSION:
            print(f"  ok    {db}  (already at schema v{ver})")
            skipped += 1
            continue
        if args.dry_run:
            print(f"  WOULD {db}  (schema v{ver} -> v{_SCHEMA_USER_VERSION})")
            migrated += 1
            continue
        backup = f"{db}.pre-normalize-{stamp}.bak"
        shutil.copy2(db, backup)
        try:
            store = load_store(db)          # triggers the migration + writes it back
            bad = _dangling(db)
            flag = 'OK' if bad == 0 else f'WARN {bad} dangling'
            print(f"  DONE  {db}  entities={len(store)} relations={len(store.relations)} "
                  f"[{flag}]  backup={os.path.basename(backup)}")
            migrated += 1
        except Exception as ex:                                 # noqa: BLE001
            # Restore from the backup so a failed migration never corrupts a case.
            shutil.copy2(backup, db)
            print(f"  FAIL  {db}  ({ex}) -- restored from backup")
            failed += 1

    verb = 'would migrate' if args.dry_run else 'migrated'
    print(f"\n{verb}: {migrated}   already current: {skipped}   failed: {failed}")
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
