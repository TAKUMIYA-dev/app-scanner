import sqlite3
from datetime import datetime

DB_PATH = "app-scanner.db"

SCHEMA_SQL = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS msi_products (
    product_code    TEXT PRIMARY KEY,          -- {GUID}
    product_name    TEXT,
    normalized_name TEXT,
    version_string  TEXT,
    vendor          TEXT,
    context         INTEGER,                   -- 1,2,4
    first_seen_utc  TEXT,                      -- ISO8601
    last_seen_utc   TEXT                       -- ISO8601
);
CREATE INDEX IF NOT EXISTS idx_msi_products_vendor ON msi_products(vendor);
CREATE INDEX IF NOT EXISTS idx_msi_products_name   ON msi_products(product_name);

-- CVE情報本体
CREATE TABLE IF NOT EXISTS vulnerabilities (
    cve_id              TEXT PRIMARY KEY,          -- e.g., CVE-2024-12345
    source              TEXT,                      -- "NVD"
    published_utc       TEXT,
    last_modified_utc   TEXT,
    severity            TEXT,                      -- e.g., CRITICAL/HIGH/MEDIUM/LOW/None
    cvss_score          REAL,                      -- 9.8 など
    cvss_vector         TEXT,                      -- e.g., CVSS:3.1/AV:N/AC:L/...
    description         TEXT,                      -- en の要約
    raw_json            TEXT                       -- 受信JSON（将来の分析向けにそのまま保存）
);

-- CPE（影響製品）を軽くフラット化して保存（簡易マッチ用）
CREATE TABLE IF NOT EXISTS vulnerabilities_cpe (
    cve_id          TEXT,
    criteria        TEXT,       -- 例: "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*"
    vendor          TEXT,       -- 例: google
    product         TEXT,       -- 例: chrome
    version_start   TEXT,       -- 例: 1.2.3（*含む場合はNULL）
    version_end     TEXT,       -- 例: 4.5.6（含む/未満など詳細はcriteria側に残す）
    vulnerable      INTEGER,    -- 1 or 0
    PRIMARY KEY (cve_id, criteria),
    FOREIGN KEY (cve_id) REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE
);

-- 同期の最終時刻などの簡易KVS
CREATE TABLE IF NOT EXISTS app_state (
    key   TEXT PRIMARY KEY,
    value TEXT
);

-- CPE master table
CREATE TABLE IF NOT EXISTS cpe (
    cpe_name_id   TEXT PRIMARY KEY,
    cpe_uri       TEXT UNIQUE NOT NULL,
    deprecated    INTEGER DEFAULT 0,
    created       TEXT,
    last_modified TEXT,
    part          TEXT,
    vendor        TEXT,
    product       TEXT,
    version       TEXT,
    "update"      TEXT,
    edition       TEXT,
    language      TEXT,
    sw_edition    TEXT,
    target_sw     TEXT,
    target_hw     TEXT,
    other         TEXT
);
CREATE INDEX IF NOT EXISTS idx_cpe_vendor_product ON cpe(vendor, product);

-- MSI 製品とCPE候補のマッチ結果（スコア付き）
CREATE TABLE IF NOT EXISTS msi_product_cpe (
    product_code   TEXT NOT NULL,
    cpe_name_id    TEXT NOT NULL,
    vendor_score   REAL,
    product_score  REAL,
    total_score    REAL,
    method         TEXT,             -- 例: "damerau_levenshtein"
    is_best        INTEGER DEFAULT 0,
    assigned_utc   TEXT,             -- ISO8601
    msi_app_name   TEXT,             -- Denormalized MSI application name
    cpe_uri        TEXT,             -- Denormalized CPE URI for quick inspection
    PRIMARY KEY (product_code, cpe_name_id),
    FOREIGN KEY (product_code) REFERENCES msi_products(product_code) ON DELETE CASCADE,
    FOREIGN KEY (cpe_name_id)  REFERENCES cpe(cpe_name_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_mpc_product ON msi_product_cpe(product_code);
CREATE INDEX IF NOT EXISTS idx_mpc_cpe ON msi_product_cpe(cpe_name_id);

"""

UPSERT_SQL = """
INSERT INTO msi_products (
    product_code, product_name, normalized_name, version_string, vendor, context, first_seen_utc, last_seen_utc
) VALUES (
    :product_code, :product_name, :normalized_name, :version_string, :vendor, :context, :now, :now
)
ON CONFLICT(product_code) DO UPDATE SET
    product_name   = COALESCE(excluded.product_name, msi_products.product_name),
    version_string = COALESCE(excluded.version_string, msi_products.version_string),
    vendor         = COALESCE(excluded.vendor, msi_products.vendor),
    context        = COALESCE(excluded.context, msi_products.context),
    last_seen_utc  = excluded.last_seen_utc;
"""


def init_db(db_path: str = DB_PATH):
    con = sqlite3.connect(db_path)
    try:
        con.executescript(SCHEMA_SQL)
        # Migration: ensure new columns exist on existing databases
        try:
            cur = con.execute("PRAGMA table_info(msi_product_cpe)")
            cols = {r[1] for r in cur.fetchall()}
            if "msi_app_name" not in cols:
                con.execute("ALTER TABLE msi_product_cpe ADD COLUMN msi_app_name TEXT")
            if "cpe_uri" not in cols:
                con.execute("ALTER TABLE msi_product_cpe ADD COLUMN cpe_uri TEXT")
        except Exception:
            pass
        
        con.commit()
    finally:
        con.close()


def save_msi_rows(rows: list[dict], db_path: str = DB_PATH):
    """rows は enum_msi_products() の返り値を想定"""
    if not rows:
        return
    now = datetime.utcnow().isoformat(timespec="seconds") + "Z"
    rows2 = []
    for r in rows:
        rows2.append(
            {
                "product_code": r.get("product_code"),
                "product_name": r.get("product_name"),
                "normalized_name": r.get("normalized_name"),
                "version_string": r.get("version_string"),
                "vendor": r.get("vendor"),
                "context": r.get("context"),
                "now": now,
            }
        )

    con = sqlite3.connect(db_path)
    try:
        con.executemany(UPSERT_SQL, rows2)
        con.commit()
    finally:
        con.close()


def get_state(key: str, db_path: str = DB_PATH) -> str | None:
    con = sqlite3.connect(db_path)
    try:
        cur = con.execute("SELECT value FROM app_state WHERE key=?", (key,))
        row = cur.fetchone()
        return row[0] if row else None
    finally:
        con.close()


def set_state(key: str, value: str, db_path: str = DB_PATH):
    con = sqlite3.connect(db_path)
    try:
        con.execute(
            """
            INSERT INTO app_state(key, value) VALUES(?, ?)
            ON CONFLICT(key) DO UPDATE SET value=excluded.value
        """,
            (key, value),
        )
        con.commit()
    finally:
        con.close()


# ---- ここをあなたの __main__ に追加 ----
if __name__ == "__main__":
    init_db(DB_PATH)
