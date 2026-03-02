import unicodedata
import re


def normalize_name(name: str) -> str:
    if not name:
        return ""

    name = unicodedata.normalize("NFKC", name)

    name = name.lower()

    name = re.sub(r"[\(\（][^)\）]*[\)\）]", "", name)

    # バージョン情報を削除
    name = re.sub(r"\b(?:v|version|build)?\s?\d+(\.\d+)+\b", "", name)

    # `-` や `:` 先頭だけ残す
    name = re.split(r"\s*[-:]\s*", name)[0]

    # 不要な記号
    name = re.sub(r"[ \[\]{}、・/\\:;!?＠@©®™“”\"'&\.\u00AE\u2122]", "", name)

    # 連続空白の除去、前後空白除去
    name = re.sub(r"\s+", "", name).strip()

    return name


def normalize_token(text: str | None) -> str:
    """Lowercase, NFKC, keep only a-z0-9 (ASCII) for fuzzy match tokens."""
    if not text:
        return ""
    s = unicodedata.normalize("NFKC", text).lower()
    # convert fullwidth alnum to ASCII via NFKC already; now remove non-alnum
    s = re.sub(r"[^a-z0-9]", "", s)
    return s


def normalize_vendor(vendor: str | None) -> str:
    """Normalize vendor names: lowercase, strip punctuation and common suffixes."""
    s = normalize_token(vendor)
    # remove common company suffixes
    suffixes = (
        "inc", "corp", "corporation", "co", "coltd", "ltd", "llc", "plc", "gmbh",
        "kk", "kabushikigaisha",  # 日本語表記のラフな正規化
    )
    for suf in suffixes:
        if s.endswith(suf):
            s = s[: -len(suf)]
            break
    return s


if __name__ == "__main__":
    from logic.msi import enum_msi_products
    msi_rows = enum_msi_products(all_users=True)
    for row in msi_rows:
        # row の中身は enum_msi_products の実装に依存（たとえば dict か tuple）
        # 仮に {"product_name": ..., "version": ..., "vendor": ...} 形式と想定
        name = row.get("product_name")
        version = row.get("version")
        vendor = row.get("vendor")

        normalized = normalize_name(name)

        print(
            f"Name={name}, Normalized={normalized}, Version={version}, Vendor={vendor}"
        )
