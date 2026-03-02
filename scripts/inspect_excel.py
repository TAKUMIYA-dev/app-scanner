from __future__ import annotations

from openpyxl import load_workbook

PATH = "msi_products true.xlsx"

def main() -> None:
    wb = load_workbook(PATH, read_only=True, data_only=True)
    ws = wb.active

    # Headers
    header_row = next(ws.iter_rows(min_row=1, max_row=1))
    headers = [cell.value for cell in header_row]

    print("HEADERS:", headers)

    # Show first 10 data rows
    count = 0
    for row in ws.iter_rows(min_row=2, values_only=True):
        print(row)
        count += 1
        if count >= 10:
            break

    # Approximate data row count
    print("TOTAL_ROWS:", ws.max_row - 1)

if __name__ == "__main__":
    main()

