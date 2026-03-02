# nvd_sync.py
import os
import sys
import json
import time
import random
import urllib.parse
import urllib.request
from email.utils import parsedate_to_datetime
from datetime import datetime, timezone, timedelta

from db.registry import init_db, get_state, set_state, DB_PATH

NVD_API_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_LOOKBACK_DAYS = 7  # 初回のみ過去7日を同期（後述のSTATEがあればそこから）
STATE_KEY = "nvd_last_modified_utc"  # app_state に保存するキー
PAGE_SIZE = 2000  # NVDの上限は2000

# -------------------------------
# ユーティリティ
# -------------------------------


def _build_url(params: dict[str, str]) -> str:
    return f"{NVD_API_ENDPOINT}?{urllib.parse.urlencode(params)}"


def _iso_ms(dt: datetime) -> str:
    """
    NVD v2.0 が要求するフォーマット（ミリ秒付きZ表記）
    例: 2025-09-15T06:54:21.000Z
    """
    dt = dt.astimezone(timezone.utc).replace(microsecond=0)
    # 必ず .000Z を付与（マイクロ秒を固定0に）
    return dt.isoformat().replace("+00:00", ".000Z")


def _parse_retry_after(value: str | None) -> float | None:
    if not value:
        return None
    try:
        # 秒数（"5"）のケース
        return float(value)
    except ValueError:
        pass
    try:
        # HTTP-date のケース
        dt = parsedate_to_datetime(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delay = (dt - datetime.now(timezone.utc)).total_seconds()
        return max(0.0, delay)
    except Exception:
        return None


def _http_get(url: str, headers: dict[str, str] | None = None) -> dict:
    """
    429/403 に強いGET。Retry-After と指数バックオフを尊重。
    環境変数 NVD_API_KEY があれば自動付与。
    """
    headers = dict(headers or {})
    api_key = os.environ.get("NVD_API_KEY")
    if api_key and "apiKey" not in headers:
        headers["apiKey"] = api_key

    req = urllib.request.Request(url, headers=headers)
    max_retries = 8
    backoff = 1.0  # sec

    for attempt in range(1, max_retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                charset = resp.headers.get_content_charset() or "utf-8"
                data = resp.read().decode(charset, errors="replace")
                return json.loads(data)

        except urllib.error.HTTPError as e:
            if e.code in (429, 403):
                ra = _parse_retry_after(e.headers.get("Retry-After"))
                wait = (
                    ra if ra is not None else min(backoff + random.uniform(0, 0.5), 120)
                )
                print(
                    f"[HTTP {e.code}] backoff {wait:.1f}s (attempt {attempt}/{max_retries})"
                )
                time.sleep(wait)
                backoff = min(backoff * 2, 120)
                continue
            # 他のHTTPエラーはそのまま投げる
            print("[NVD] GET failed (HTTP):", url)
            raise

        except Exception as e:
            wait = min(backoff + random.uniform(0, 0.5), 60)
            print(
                f"[HTTP GET error] {e} → retry in {wait:.1f}s (attempt {attempt}/{max_retries})"
            )
            time.sleep(wait)
            backoff = min(backoff * 2, 60)

    raise RuntimeError(f"Failed to GET after {max_retries} attempts: {url}")


def _parse_cvss(metrics: dict) -> tuple[str | None, float | None, str | None]:
    """CVSS v3.x を優先（なければ v2）。"""
    try:
        for k in ("cvssMetricV31", "cvssMetricV30"):
            arr = metrics.get(k)
            if arr and isinstance(arr, list) and arr[0].get("cvssData"):
                d = arr[0]["cvssData"]
                return (
                    arr[0].get("baseSeverity"),
                    d.get("baseScore"),
                    d.get("vectorString"),
                )
        arr = metrics.get("cvssMetricV2")
        if arr and isinstance(arr, list) and arr[0].get("cvssData"):
            d = arr[0]["cvssData"]
            return arr[0].get("baseSeverity"), d.get("baseScore"), d.get("vectorString")
    except Exception:
        pass
    return None, None, None


def _extract_cpe_configs(cve: dict) -> list[dict]:
    """
    configurations が dict のときも list のときも吸収して、
    nodes[*].cpeMatch[] から CPE 情報を抽出する。
    """
    out: list[dict] = []

    cfgs = cve.get("configurations")
    if not cfgs:
        return out

    # dict でも list でも配列に正規化
    cfg_list = []
    if isinstance(cfgs, dict):
        cfg_list = [cfgs]
    elif isinstance(cfgs, list):
        cfg_list = cfgs
    else:
        return out

    def add_match(m):
        # 'criteria' と 'cpe23Uri' のどちらにも対応
        crit = m.get("criteria") or m.get("cpe23Uri")
        if not crit:
            return
        vendor = product = None
        parts = crit.split(":")
        # cpe:2.3:a:vendor:product:version:...
        if len(parts) >= 5:
            vendor = parts[3]
            product = parts[4]
        out.append({
            "criteria": crit,
            "vendor": vendor,
            "product": product,
            "version_start": m.get("versionStartIncluding") or m.get("versionStartExcluding"),
            "version_end":   m.get("versionEndIncluding")   or m.get("versionEndExcluding"),
            "vulnerable": 1 if m.get("vulnerable") else 0,
        })

    def walk(node):
        # cpeMatch / cpe_match の表記ゆれに念のため対応
        matches = node.get("cpeMatch") or node.get("cpe_match") or []
        for m in matches:
            if isinstance(m, dict):
                add_match(m)
        for child in node.get("children") or []:
            if isinstance(child, dict):
                walk(child)

    for cfg in cfg_list:
        nodes = []
        if isinstance(cfg, dict):
            nodes = cfg.get("nodes") or []
        elif isinstance(cfg, list):
            nodes = cfg
        for n in nodes:
            if isinstance(n, dict):
                walk(n)

    return out

def upsert_vulns(cves: list[dict]):
    """vulnerabilities / vulnerabilities_cpe にUPSERT"""
    import sqlite3

    con = sqlite3.connect(DB_PATH)
    try:
        v_sql = """
        INSERT INTO vulnerabilities(cve_id, source, published_utc, last_modified_utc, severity, cvss_score, cvss_vector, description, raw_json)
        VALUES(?,?,?,?,?,?,?,?,?)
        ON CONFLICT(cve_id) DO UPDATE SET
            source=excluded.source,
            published_utc=excluded.published_utc,
            last_modified_utc=excluded.last_modified_utc,
            severity=COALESCE(excluded.severity, vulnerabilities.severity),
            cvss_score=COALESCE(excluded.cvss_score, vulnerabilities.cvss_score),
            cvss_vector=COALESCE(excluded.cvss_vector, vulnerabilities.cvss_vector),
            description=COALESCE(excluded.description, vulnerabilities.description),
            raw_json=excluded.raw_json;
        """
        cpe_sql = """
        INSERT INTO vulnerabilities_cpe(cve_id, criteria, vendor, product, version_start, version_end, vulnerable)
        VALUES(?,?,?,?,?,?,?)
        ON CONFLICT(cve_id, criteria) DO UPDATE SET
            vendor=excluded.vendor,
            product=excluded.product,
            version_start=excluded.version_start,
            version_end=excluded.version_end,
            vulnerable=excluded.vulnerable;
        """

        cur = con.cursor()
        for item in cves:
            cve_id = item.get("id")
            pub = item.get("published")
            mod = item.get("lastModified")
            metrics = item.get("metrics") or {}
            severity, score, vector = _parse_cvss(metrics)

            desc = ""
            for d in item.get("descriptions") or []:
                if d.get("lang") == "en":
                    desc = d.get("value") or ""
                    break

            cur.execute(
                v_sql,
                (
                    cve_id,
                    "NVD",
                    pub,
                    mod,
                    severity,
                    score,
                    vector,
                    desc,
                    json.dumps(item, ensure_ascii=False),
                ),
            )

            for c in _extract_cpe_configs(item):
                cur.execute(
                    cpe_sql,
                    (
                        cve_id,
                        c["criteria"],
                        c["vendor"],
                        c["product"],
                        c["version_start"],
                        c["version_end"],
                        c["vulnerable"],
                    ),
                )

        con.commit()
    finally:
        con.close()


# -------------------------------
# メイン処理（差分同期）
# -------------------------------


def main():
    # 文字化け対策
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

    init_db(DB_PATH)

    # 直近ウィンドウ（初回はデフォルト、次回以降は state から）
    last = get_state(STATE_KEY, DB_PATH)
    if last:
        start_dt = datetime.fromisoformat(last.replace("Z", "+00:00"))
    else:
        start_dt = datetime.now(timezone.utc) - timedelta(days=DEFAULT_LOOKBACK_DAYS)
    end_dt = datetime.now(timezone.utc)

    last_mod_start = _iso_ms(start_dt)
    last_mod_end = _iso_ms(end_dt)

    print(f"[NVD] sync window: {last_mod_start} → {last_mod_end}")

    headers = {}
    if os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]

    start_index = 0
    total_results = None
    fetched = 0

    while True:
        params = {
            "lastModStartDate": last_mod_start,  # ← 修正ポイント
            "lastModEndDate": last_mod_end,  # ← 修正ポイント
            "startIndex": str(start_index),
            "resultsPerPage": str(PAGE_SIZE),
        }
        url = _build_url(params)

        try:
            data = _http_get(url, headers)
        except Exception:
            # デバッグ時にURLを出して原因を掴みやすく
            print("[NVD] GET failed:", url)
            raise

        total_results = data.get("totalResults", 0)
        vulns = data.get("vulnerabilities") or []

        # {"cve": {...}} ラップ吸収
        cves = []
        for v in vulns:
            cves.append(v["cve"] if "cve" in v else v)

        if cves:
            upsert_vulns(cves)
            fetched += len(cves)
            print(f"[NVD] upserted: {fetched}/{total_results} (this page: {len(cves)})")

        start_index += PAGE_SIZE
        if start_index >= total_results:
            break

        # レート制御（APIキーなしでも穏やかに）
        time.sleep(0.6)

    # 次回開始点（今回のend）を保存
    set_state(STATE_KEY, last_mod_end, DB_PATH)
    print(f"[NVD] done. total upserted: {fetched}. next start: {last_mod_end}")


if __name__ == "__main__":
    main()
