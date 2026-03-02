from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Optional

from openpyxl import load_workbook

DB_PATH = Path("app-scanner.db")
XLSX_PATH = Path("msi_products true.xlsx")

TABLE_NAME = "msi_truth_expected"


def to_null(val) -> Optional[str]:
    if val is None:
        return None
    s = str(val).strip()
    if not s or s.lower() == "null":
        return None
    return s


def shorten_cpe_uri(raw: Optional[str]) -> Optional[str]:
    if raw is None:
        return None
    s = str(raw).strip()
    if not s or s.lower() == "null":
        return None
    if s.startswith("cpe:2.3:"):
        parts = s.split(":")
        if len(parts) >= 5:
            return ":".join(parts[:5])
        return s
    if s.startswith("cpe:/"):
        parts = s.split(":")
        if len(parts) >= 4:
            return ":".join(parts[:4])
        return s
    return s


def main() -> None:
    if not XLSX_PATH.exists():
        raise SystemExit(f"Input Excel not found: {XLSX_PATH}")
    if not DB_PATH.exists():
        raise SystemExit(f"Database not found: {DB_PATH}")

    wb = load_workbook(XLSX_PATH, read_only=True, data_only=True)
    ws = wb.active

    header_cells = next(ws.iter_rows(min_row=1, max_row=1))
    headers = [c.value for c in header_cells]

    try:
        i_code = headers.index("ProductCode")
        i_app = headers.index("AppName")
        i_cpe_uri = headers.index("cpe_uri")
        i_cpe_id = headers.index("cpe_id")
    except ValueError as e:
        raise SystemExit(f"Required column missing: {e}. Found: {headers}")

    con = sqlite3.connect(str(DB_PATH))
    try:
        con.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {TABLE_NAME} (
                product_code TEXT PRIMARY KEY,
                app_name     TEXT,
                cpe_name_id  TEXT,
                cpe_uri      TEXT
            )
            """
        )

        inserted = 0
        updated = 0
        for row in ws.iter_rows(min_row=2, values_only=True):
            product_code = to_null(row[i_code])
            app_name = to_null(row[i_app])
            cpe_id = to_null(row[i_cpe_id])
            cpe_uri = shorten_cpe_uri(row[i_cpe_uri])

            if product_code is None:
                # Skip completely invalid rows
                continue

            cur = con.execute(
                f"SELECT 1 FROM {TABLE_NAME} WHERE product_code=?",
                (product_code,),
            )
            exists = cur.fetchone() is not None

            con.execute(
                f"""
                INSERT INTO {TABLE_NAME}(product_code, app_name, cpe_name_id, cpe_uri)
                VALUES(?, ?, ?, ?)
                ON CONFLICT(product_code) DO UPDATE SET
                    app_name=excluded.app_name,
                    cpe_name_id=excluded.cpe_name_id,
                    cpe_uri=excluded.cpe_uri
                """,
                (product_code, app_name, cpe_id, cpe_uri),
            )
            inserted += 0 if exists else 1
            updated += 1 if exists else 0

        con.commit()
        cur = con.execute(f"SELECT COUNT(*) FROM {TABLE_NAME}")
        total = cur.fetchone()[0]
        print(f"Upserted: {inserted} inserted, {updated} updated. Total rows: {total}.")
    finally:
        con.close()


if __name__ == "__main__":
    main()

