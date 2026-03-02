# nvd_seed.py
import os
import random
import sys
import time
import json
import sqlite3
from datetime import datetime, timezone

# 既存モジュールから流用
from db.registry import init_db, DB_PATH
from nvd_sync import upsert_vulns, _http_get, _build_url  # 既に作成済みの関数を再利用

API_HEADERS = {}
if os.environ.get("NVD_API_KEY"):
    API_HEADERS["apiKey"] = os.environ["NVD_API_KEY"]

NVD_PAGE_SIZE = 1000  # ページサイズを下げてレート制御
# ---- 補正マッピング（normalized_name → 検索キーワード）----
# まずは最低限。動かしながら増やす想定でOK。
NAME_MAP = {
    "googlechrome": "google chrome",
    "visualstudiocode": "microsoft visual studio code",
    "adobereader": "adobe acrobat reader",
    "adobeacrobatreader": "adobe acrobat reader",
    "7zip": "7-zip",
    "winrar": "winrar",
    "microsoftedge": "microsoft edge",
    "vlcmediaplayer": "vlc media player",
    "thunderbird": "mozilla thunderbird",
    "firefox": "mozilla firefox",
}


def _smoke_test():
    from nvd_sync import _build_url, _http_get

    url = _build_url({"keywordSearch": "google chrome", "resultsPerPage": "5"})
    data = _http_get(url, headers=API_HEADERS)
    print(
        "smoke total:",
        data.get("totalResults"),
        "first ids:",
        [(x.get("cve") or x).get("id") for x in (data.get("vulnerabilities") or [])],
    )


def _load_installed_products() -> list[tuple[str | None, str | None]]:
    """
    DBからインストール製品の (vendor, normalized_name) を取得。
    まだDBが空でも動くように例外に強く。
    """
    con = sqlite3.connect(DB_PATH)
    try:
        cur = con.execute(
            """
            SELECT LOWER(COALESCE(vendor,'')) AS vendor, LOWER(COALESCE(normalized_name,'')) AS nn
            FROM msi_products
            WHERE COALESCE(normalized_name,'') <> ''
        """
        )
        return [(row[0] or None, row[1] or None) for row in cur.fetchall()]
    finally:
        con.close()


def _build_keyword(vendor: str | None, normalized_name: str | None) -> str | None:
    """
    1) 明示マップがあればそれを使う
    2) なければ vendor + normalized_name を空白区切り
    3) vendor が空なら normalized_name 単体
    """
    if not normalized_name:
        return None
    if normalized_name in NAME_MAP:
        return NAME_MAP[normalized_name]
    if vendor and vendor not in ("", "unknown"):
        return f"{vendor} {normalized_name}"
    return normalized_name


def _fetch_all_by_keyword(keyword: str):
    fetched = 0
    start_index = 0
    total_results = None

    while True:
        params = {
            "keywordSearch": keyword,
            "startIndex": str(start_index),
            "resultsPerPage": str(NVD_PAGE_SIZE),
        }
        url = _build_url(params)
        # ← APIキーを渡す
        data = _http_get(url, headers=API_HEADERS)

        total_results = data.get("totalResults", 0)
        items = data.get("vulnerabilities") or []

        cves = []
        for v in items:
            cves.append(v["cve"] if "cve" in v else v)

        if cves:
            upsert_vulns(cves)
            fetched += len(cves)
            print(f"[seed] '{keyword}': +{len(cves)} (total {fetched}/{total_results})")

        start_index += NVD_PAGE_SIZE
        if start_index >= total_results:
            break

        # ページ間の待機（APIキーありでも穏やかに）
        time.sleep(1.2)

    print(f"[seed] '{keyword}' done. total fetched={fetched}")


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass
    _smoke_test()
    return

    init_db(DB_PATH)

    apps = _load_installed_products()
    print(f"[seed] installed apps (vendor, normalized_name) = {len(apps)} rows")

    # 重複除去しつつキーワードを作る
    keywords = []
    seen = set()
    for vendor, nn in apps:
        kw = _build_keyword(vendor, nn)
        if not kw:
            continue
        kw = kw.strip()
        if kw and kw not in seen:
            keywords.append(kw)
            seen.add(kw)

    print(f"[seed] target keywords: {len(keywords)}")
    for kw in keywords:
        print(f"[seed] start: {kw}")
        _fetch_all_by_keyword(kw)
        # キーワード間の待機（分散させる）
        time.sleep(3 + random.random() * 2)

    print("[seed] baseline completed.")


if __name__ == "__main__":
    main()
