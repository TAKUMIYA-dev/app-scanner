import ctypes
from ctypes import wintypes


ERROR_SUCCESS = 0
ERROR_NO_MORE_ITEMS = 259
ERROR_ACCESS_DENIED = 5
ERROR_MORE_DATA = 234

# MSIINSTALLCONTEXT values (DWORD)
MSIINSTALLCONTEXT_USERMANAGED = 1
MSIINSTALLCONTEXT_USERUNMANAGED = 2
MSIINSTALLCONTEXT_MACHINE = 4
MSIINSTALLCONTEXT_ALL = (
    MSIINSTALLCONTEXT_USERMANAGED
    | MSIINSTALLCONTEXT_USERUNMANAGED
    | MSIINSTALLCONTEXT_MACHINE
)

# Load msi.dll
msi = ctypes.WinDLL("msi", use_last_error=True)

# UINT MsiEnumProductsExW(
#   LPCWSTR szProductCode, LPCWSTR szUserSid, DWORD dwContext, DWORD dwIndex,
#   LPWSTR  szInstalledProductCode, MSIINSTALLCONTEXT *pdwInstalledContext,
#   LPWSTR  szSid, LPDWORD pcchSid)
MsiEnumProductsExW = msi.MsiEnumProductsExW
MsiEnumProductsExW.argtypes = [
    wintypes.LPCWSTR,  # szProductCode (NULL = all)
    wintypes.LPCWSTR,  # szUserSid
    wintypes.DWORD,  # dwContext (bitmask ok)
    wintypes.DWORD,  # dwIndex
    wintypes.LPWSTR,  # szInstalledProductCode (WCHAR[39])
    ctypes.POINTER(wintypes.DWORD),  # pdwInstalledContext
    wintypes.LPWSTR,  # szSid (optional)
    ctypes.POINTER(wintypes.DWORD),  # pcchSid (in/out, optional)
]
MsiEnumProductsExW.restype = wintypes.UINT

# UINT MsiGetProductInfoW(LPCWSTR szProduct, LPCWSTR szAttribute,
#                         LPWSTR lpValueBuf, LPDWORD pcchValueBuf)
MsiGetProductInfoW = msi.MsiGetProductInfoW
MsiGetProductInfoW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.LPCWSTR,
    wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD),
]
MsiGetProductInfoW.restype = wintypes.UINT


def msi_get_property(product_code: str, prop: str) -> str | None:
    """Get MSI property (e.g., 'ProductName', 'VersionString')."""
    # 1st try with a small buffer; grow if needed
    size = wintypes.DWORD(0)
    # Probe size (pass None buffer -> some props return size, some need two-step; handle both)
    rc = MsiGetProductInfoW(product_code, prop, None, ctypes.byref(size))
    if rc == ERROR_SUCCESS and size.value == 0:
        # Property exists but empty
        return ""
    # Allocate (size is length incl. null; if 0 or unknown, start with 256)
    n = max(256, size.value + 1)
    buf = ctypes.create_unicode_buffer(n)
    size = wintypes.DWORD(n)
    rc = MsiGetProductInfoW(product_code, prop, buf, ctypes.byref(size))
    if rc == ERROR_MORE_DATA:
        # Grow and retry exactly once
        n = size.value + 1
        buf = ctypes.create_unicode_buffer(n)
        size = wintypes.DWORD(n)
        rc = MsiGetProductInfoW(product_code, prop, buf, ctypes.byref(size))
    return buf.value if rc == ERROR_SUCCESS else None


def enum_msi_products(all_users: bool = True):
    """Yield dicts: {product_code, context, product_name, version_string, sid?}"""
    results = []
    # Try all-users (Everyone) first; fallback to current user if ACCESS_DENIED
    candidates = []
    if all_users:
        candidates.append("s-1-1-0")  # Everyone (needs admin)
    candidates.append(None)  # current user + machine

    for user_sid in candidates:
        index = 0
        while True:
            code_buf = ctypes.create_unicode_buffer(39)  # WCHAR[39] for ProductCode
            ctx = wintypes.DWORD(0)
            # We don't need the SID value -> pass NULL/NULL (legal)
            rc = MsiEnumProductsExW(
                None,
                user_sid,
                MSIINSTALLCONTEXT_ALL,
                index,
                code_buf,
                ctypes.byref(ctx),
                None,
                None,
            )
            if rc == ERROR_ACCESS_DENIED:
                # break out of this SID attempt; try next (current user)
                break
            if rc == ERROR_NO_MORE_ITEMS:
                break
            if rc != ERROR_SUCCESS:
                # Skip unexpected errors but advance the index to avoid loop
                index += 1
                continue

            product_code = code_buf.value
            name = msi_get_property(
                product_code, "ProductName"
            )  # INSTALLPROPERTY_PRODUCTNAME
            ver = msi_get_property(
                product_code, "VersionString"
            )  # INSTALLPROPERTY_VERSIONSTRING
            vendor = msi_get_property(product_code, "Publisher")
            results.append(
                {
                    "product_code": product_code,
                    "context": ctx.value,  # 1=USERMANAGED, 2=USERUNMANAGED, 4=MACHINE
                    "product_name": name,
                    "version_string": ver,
                    "vendor": vendor,
                }
            )
            index += 1
        # If we successfully enumerated anything for this SID, no need to try other SIDs
        if results and user_sid is not None:
            break
    return results


if __name__ == "__main__":
    msi_rows = enum_msi_products(all_users=True)

    # 表示
    for r in msi_rows:
        ctx = r["context"]
        ctx_label = {1: "USERMANAGED", 2: "USERUNMANAGED", 4: "MACHINE"}.get(
            ctx, str(ctx)
        )
        print(
            f"{r['product_name'] or '(no name)'}  "
            f"Version: {r['version_string'] or '?'}  "
            f"Vendor: {r['vendor'] or '?'}  "
            f"[{ctx_label}]  ProductCode: {r['product_code']}\n"
        )
