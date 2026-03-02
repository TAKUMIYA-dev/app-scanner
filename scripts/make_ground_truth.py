from __future__ import annotations

import csv
from pathlib import Path
from typing import Optional

from openpyxl import load_workbook

SRC_XLSX = Path("msi_products true.xlsx")
OUT_CSV = Path("db") / "cpe_ground_truth.csv"


def shorten_cpe_uri(raw: Optional[str]) -> str:
    if raw is None:
        return "NULL"
    s = str(raw).strip()
    if not s or s.lower() == "null":
        return "NULL"

    # Handle CPE 2.3 (cpe:2.3:part:vendor:product:version:...)
    if s.startswith("cpe:2.3:"):
        parts = s.split(":")
        # Need first 5 tokens: cpe, 2.3, part, vendor, product
        if len(parts) >= 5:
            return ":".join(parts[:5])
        return s

    # Handle CPE 2.2 (cpe:/part:vendor:product:version:...)
    if s.startswith("cpe:/"):
        # cpe:/a:vendor:product:...
        # We want up to product, i.e., keep first 4 tokens after splitting on ':'
        parts = s.split(":")
        if len(parts) >= 4:
            return ":".join(parts[:4])
        return s

    # Unknown format; return as-is
    return s


def to_null(val) -> str:
    if val is None:
        return "NULL"
    s = str(val).strip()
    if not s or s.lower() == "null":
        return "NULL"
    return s


def main() -> None:
    wb = load_workbook(SRC_XLSX, read_only=True, data_only=True)
    ws = wb.active

    # Read header indices
    header_cells = next(ws.iter_rows(min_row=1, max_row=1))
    headers = [c.value for c in header_cells]

    # Expected columns
    try:
        idx_product_code = headers.index("ProductCode")
        idx_app_name = headers.index("AppName")
        idx_cpe_uri = headers.index("cpe_uri")
        idx_cpe_id = headers.index("cpe_id")
    except ValueError as e:
        raise SystemExit(f"Required column missing: {e}. Found headers: {headers}")

    OUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    with OUT_CSV.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["ProductCode", "AppName", "cpe_id", "cpe_uri"])  # cpe_uri is truncated per spec

        for row in ws.iter_rows(min_row=2, values_only=True):
            product_code = to_null(row[idx_product_code])
            app_name = to_null(row[idx_app_name])
            cpe_id = to_null(row[idx_cpe_id])
            cpe_uri = shorten_cpe_uri(row[idx_cpe_uri])

            # Ensure that apps without CPE still appear with NULLs
            # We've already normalized NULLs above.
            writer.writerow([product_code, app_name, cpe_id, cpe_uri])

    print(f"Wrote: {OUT_CSV}")


if __name__ == "__main__":
    main()

