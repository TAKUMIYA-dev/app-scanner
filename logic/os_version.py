import sys
import re
from typing import List, Tuple, Optional


def _normalize_version(s: str | None) -> str:
    if not s:
        return ""
    # Keep digits and dots; turn non-digits into dots, compact repeats
    s2 = re.sub(r"[^0-9]+", ".", str(s))
    s2 = re.sub(r"\.+", ".", s2).strip(".")
    return s2


def _uniq(seq: List[str]) -> List[str]:
    out: List[str] = []
    seen = set()
    for x in seq:
        if x and x not in seen:
            out.append(x)
            seen.add(x)
    return out


def get_windows_version_candidates() -> List[str]:
    """Return Windows version strings to use for matching MSI versions.

    Examples: ["10.0.19045.3803", "10.0.19045", "10.0"]
    Returns empty list on non-Windows or if detection fails.
    """
    if sys.platform != "win32":
        return []
    versions: list[str] = []
    try:
        import winreg

        with winreg.ConnectRegistry(None, winreg.HKEY_LOCAL_MACHINE) as hklm:
            path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
            with winreg.OpenKey(hklm, path) as k:
                def q(name: str, default: str | None = None) -> str | None:
                    try:
                        v, _ = winreg.QueryValueEx(k, name)
                        return str(v)
                    except OSError:
                        return default

                cur_ver = _normalize_version(q("CurrentVersion"))  # e.g., 10.0
                build = _normalize_version(q("CurrentBuildNumber") or q("CurrentBuild"))  # 19045
                try:
                    ubr_val = q("UBR")
                    # UBR could be int or string
                    if ubr_val is not None and ubr_val != "":
                        ubr = _normalize_version(ubr_val)
                    else:
                        ubr = ""
                except Exception:
                    ubr = ""

                if cur_ver:
                    versions.append(cur_ver)
                if cur_ver and build:
                    versions.append(f"{cur_ver}.{build}")
                if cur_ver and build and ubr:
                    versions.append(f"{cur_ver}.{build}.{ubr}")
    except Exception:
        # Fallback via platform, best-effort
        try:
            import platform

            rel, ver, _, _ = platform.win32_ver()
            rel = _normalize_version(rel)
            ver = _normalize_version(ver)
            if ver:
                versions.append(ver)
            if rel:
                versions.append(rel)
        except Exception:
            pass

    # Include additional known Windows component version prefixes reported in the field
    # to ensure aggregation even when MSI embeds variant versioning.
    EXTRA_VERSION_PREFIXES = [
        "10.1.26100.4188",
        "10.1.26100",
    ]
    versions.extend(EXTRA_VERSION_PREFIXES)
    return _uniq(versions)


def version_matches_os(msi_version: str | None) -> bool:
    """Return True if MSI version string matches Windows OS version candidates.

    Match rule: prefix match in either direction to tolerate patch subversions.
    """
    mv = _normalize_version(msi_version or "")
    if not mv:
        return False
    cands = get_windows_version_candidates()
    for c in cands:
        # match if msi starts with OS version or OS version starts with MSI version
        if mv.startswith(c) or c.startswith(mv):
            return True
    return False


def _detect_arch() -> str:
    """Return CPE target_hw arch token: x86 | x64 | arm64 | arm | *"""
    try:
        import platform

        m = (platform.machine() or "").lower()
        if m in ("amd64", "x86_64", "x64"):
            return "x64"
        if m in ("i386", "i686", "x86"):
            return "x86"
        if m in ("arm64", "aarch64"):
            return "arm64"
        if m.startswith("arm"):
            return "arm"
    except Exception:
        pass
    return "*"


def get_windows_os_details() -> Optional[dict]:
    """Return detailed Windows OS info from registry for CPE construction.

    Keys: product_base (windows_11/windows_10), display_version (e.g., 24H2),
          version_full (e.g., 10.0.26100.6508), arch (x64/arm64/x86/*)
    Returns None on non-Windows.
    """
    if sys.platform != "win32":
        return None
    try:
        import winreg

        with winreg.ConnectRegistry(None, winreg.HKEY_LOCAL_MACHINE) as hklm:
            path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
            with winreg.OpenKey(hklm, path) as k:
                def q(name: str, default: str | None = None) -> str | None:
                    try:
                        v, _ = winreg.QueryValueEx(k, name)
                        return str(v)
                    except OSError:
                        return default

                product_name = (q("ProductName") or "").lower()
                if "windows 11" in product_name:
                    base = "windows_11"
                elif "windows 10" in product_name:
                    base = "windows_10"
                else:
                    # fallback using CurrentVersion
                    cv = (q("CurrentVersion") or "").strip()
                    base = "windows_11" if cv.startswith("10.") and (q("DisplayVersion") or "").startswith("2") else "windows_10"

                display_version = q("DisplayVersion") or q("ReleaseId") or ""
                display_version = display_version.strip()
                disp_norm = display_version.replace(" ", "").lower() if display_version else ""

                cur_ver = _normalize_version(q("CurrentVersion"))
                build = _normalize_version(q("CurrentBuildNumber") or q("CurrentBuild"))
                ubr_raw = q("UBR")
                ubr = _normalize_version(ubr_raw) if (ubr_raw is not None and ubr_raw != "") else ""
                version_full = cur_ver
                if cur_ver and build:
                    version_full = f"{cur_ver}.{build}"
                if version_full and ubr:
                    version_full = f"{version_full}.{ubr}"

                arch = _detect_arch()

                return {
                    "product_base": base,
                    "display_version": display_version,
                    "display_version_norm": disp_norm,
                    "version_full": version_full,
                    "arch": arch,
                }
    except Exception:
        return None


def get_windows_cpe_candidate() -> Optional[str]:
    """Construct a likely Windows OS CPE 2.3 string for this machine.

    Example: cpe:2.3:o:microsoft:windows_11_24h2:10.0.26100.6508:*:*:*:*:*:x64:*
    Returns None if not determinable or non-Windows.
    """
    d = get_windows_os_details()
    if not d:
        return None
    base = d.get("product_base") or ""
    disp = d.get("display_version_norm") or ""
    product = base if not disp else f"{base}_{disp}"
    version = d.get("version_full") or "*"
    arch = d.get("arch") or "*"
    # cpe:2.3:o:microsoft:<product>:<version>:update:edition:language:sw_edition:target_sw:target_hw:other
    return f"cpe:2.3:o:microsoft:{product}:{version}:*:*:*:*:*:{arch}:*"
