import sqlite3

DB_PATH = "app-scanner.db"
TABLE = "msi_truth_expected"

def main() -> None:
    con = sqlite3.connect(DB_PATH)
    try:
        cur = con.execute(f"PRAGMA table_info({TABLE})")
        cols = [r[1] for r in cur.fetchall()]
        print("Columns:", cols)
        for row in con.execute(
            f"SELECT product_code, app_name, cpe_name_id, cpe_uri FROM {TABLE} ORDER BY rowid LIMIT 10"
        ):
            print(row)
    finally:
        con.close()

if __name__ == "__main__":
    main()

