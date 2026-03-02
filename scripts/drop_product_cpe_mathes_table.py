import sqlite3
import os
import shutil
import datetime
import sys


def main():
    db_path = os.path.join(os.getcwd(), 'app-scanner.db')
    if not os.path.exists(db_path):
        print(f"ERROR: Database not found: {db_path}")
        sys.exit(1)

    # Backup before destructive change
    timestamp = datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
    backup_path = f"{db_path}.bak-{timestamp}"
    try:
        shutil.copy2(db_path, backup_path)
        print(f"Backup created: {backup_path}")
    except Exception as e:
        print(f"ERROR: Failed to create backup: {e}")
        sys.exit(1)

    # Determine target table
    target = sys.argv[1] if len(sys.argv) > 1 else 'product_cpe_mathes'

    conn = sqlite3.connect(db_path)
    try:
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = {row[0] for row in cur.fetchall()}

        if target in tables:
            cur.execute(f'DROP TABLE IF EXISTS "{target}"')
            conn.commit()
            print(f"Dropped table: {target}")
        else:
            print(f"Table not found (no action taken): {target}")

        # Verify
        cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        remaining = {row[0] for row in cur.fetchall()}
        print("Remaining tables:")
        for name in sorted(remaining):
            print(f" - {name}")
    finally:
        conn.close()


if __name__ == '__main__':
    main()
