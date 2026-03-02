import sqlite3
import sys
import os
from typing import Optional


DB_PATH = os.path.join(os.getcwd(), "app-scanner.db")


def _shorten_cpe_uri(raw: Optional[str]) -> Optional[str]:
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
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


def add_truth(product_code: str, cpe_name_id: str, db_path: str = DB_PATH) -> None:
    con = sqlite3.connect(db_path)
    try:
        con.row_factory = sqlite3.Row
        cur = con.cursor()

        m = cur.execute(
            "SELECT product_name, vendor FROM msi_products WHERE product_code=?",
            (product_code,),
        ).fetchone()
        if not m:
            raise SystemExit(f"ERROR: product_code not found in msi_products: {product_code}")

        c = cur.execute(
            "SELECT product, vendor, cpe_uri FROM cpe WHERE cpe_name_id=?",
            (cpe_name_id,),
        ).fetchone()
        if not c:
            raise SystemExit(f"ERROR: cpe_name_id not found in cpe: {cpe_name_id}")

        short_uri = _shorten_cpe_uri(c["cpe_uri"] if c else None)

        # Upsert into new truth table (one row per product_code)
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS msi_truth_expected (
                product_code TEXT PRIMARY KEY,
                app_name     TEXT,
                cpe_name_id  TEXT,
                cpe_uri      TEXT
            )
            """
        )

        cur.execute(
            """
            INSERT INTO msi_truth_expected(product_code, app_name, cpe_name_id, cpe_uri)
            VALUES(?, ?, ?, ?)
            ON CONFLICT(product_code) DO UPDATE SET
                app_name=excluded.app_name,
                cpe_name_id=excluded.cpe_name_id,
                cpe_uri=excluded.cpe_uri
            """,
            (
                product_code,
                (m["product_name"] or None),
                cpe_name_id,
                short_uri,
            ),
        )
        con.commit()
        print(
            "Added expected truth:",
            product_code,
            cpe_name_id,
            (m["product_name"] or ""),
            (short_uri or ""),
        )
    finally:
        con.close()


def main(argv: list[str]) -> None:
    if len(argv) != 3:
        print("Usage: python scripts/add_truth_match.py <product_code> <cpe_name_id>")
        raise SystemExit(2)
    _, product_code, cpe_name_id = argv
    add_truth(product_code, cpe_name_id)


if __name__ == "__main__":
    main(sys.argv)
