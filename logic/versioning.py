import re
from typing import List, Optional


def normalize_version_string(s: str | None) -> str:
    if not s:
        return ""
    s2 = re.sub(r"[^0-9]+", ".", str(s))
    s2 = re.sub(r"\.+", ".", s2).strip(".")
    return s2


def parse_version_list(s: str | None) -> List[int]:
    s2 = normalize_version_string(s)
    if not s2:
        return []
    try:
        return [int(x) for x in s2.split(".") if x != ""]
    except Exception:
        return []


def compare_versions(a: str | None, b: str | None) -> Optional[int]:
    """Compare version strings numerically.

    Returns -1 if a<b, 0 if equal, 1 if a>b, or None if comparison not possible.
    """
    la = parse_version_list(a)
    lb = parse_version_list(b)
    if not la or not lb:
        return None
    n = max(len(la), len(lb))
    la += [0] * (n - len(la))
    lb += [0] * (n - len(lb))
    for xa, xb in zip(la, lb):
        if xa < xb:
            return -1
        if xa > xb:
            return 1
    return 0


def is_version_less(a: str | None, b: str | None) -> Optional[bool]:
    c = compare_versions(a, b)
    return (c == -1) if c is not None else None


def extract_cpe_version_from_criteria(criteria: str | None) -> str | None:
    """Extract version token from CPE 2.3 criteria string.

    Returns None if not parseable or wildcard.
    """
    if not criteria:
        return None
    try:
        parts = criteria.split(":")
        # cpe:2.3:<part>:<vendor>:<product>:<version>
        if len(parts) >= 6:
            ver = parts[5]
            if ver and ver not in ("*", "-"):
                return ver
    except Exception:
        return None
    return None

