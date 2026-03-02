import sqlite3
from datetime import datetime, timezone
from typing import Iterable

from db.registry import DB_PATH
from logic.normalized import normalize_name, normalize_token, normalize_vendor
from logic.os_version import version_matches_os, get_windows_version_candidates, get_windows_cpe_candidate
from logic.similarity import (
    similarity_ratio,
    hamming_similarity_ratio,
    indel_similarity_ratio,
    jaro_similarity,
    jaro_winkler_similarity,
    levenshtein_similarity_ratio,
    osa_similarity_ratio,
    prefix_similarity_ratio,
    postfix_similarity_ratio,
)


# Vendor is used only as a gating condition (not part of total score)
# Candidates with vendor similarity below this threshold are discarded.
VENDOR_GATE_THRESHOLD = 0.7
PRODUCT_WEIGHT = 1.0  # total score = product similarity only


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def _candidate_prefixes(msi_vendor: str | None, msi_prodname: str | None) -> tuple[str | None, str | None]:
    v = normalize_vendor(msi_vendor)
    p = normalize_token(normalize_name(msi_prodname or ""))
    vp = v[:6] if len(v) >= 2 else None
    pp = p[:6] if len(p) >= 2 else None
    return vp, pp


def _is_windows_component(msi_vendor: str | None, msi_prodname: str | None, msi_version: str | None = None) -> bool:
    """Heuristically determine whether the MSI entry is a Windows OS component/update.

    Criteria:
    - Either MSI version matches OS version (prefix-allow) OR
    - Vendor normalized equals 'microsoft' AND product name contains 'windows'

    This intentionally avoids matching other Microsoft products (Office, Edge, etc.).
    """
    # Version-based detection (user requested)
    try:
        if version_matches_os(msi_version):
            return True
    except Exception:
        pass
    # Fallback to vendor/name heuristic
    v = normalize_vendor(msi_vendor)
    if v != "microsoft":
        return False
    name = (msi_prodname or "").lower()
    return "windows" in name


def _fetch_cpe_candidates(con: sqlite3.Connection, vp: str | None, pp: str | None, limit: int = 4000) -> list[tuple[str, str, str]]:
    """
    Return list of (cpe_name_id, vendor, product) limited by anchored LIKE filters.
    """
    out: dict[str, tuple[str, str, str]] = {}
    cur = con.cursor()
    # Prefer strong filter: vendor AND product prefix
    if vp and pp:
        for row in cur.execute(
            """
            SELECT cpe_name_id, vendor, product
            FROM cpe
            WHERE deprecated=0
              AND vendor LIKE ? AND product LIKE ?
            LIMIT ?
            """,
            (vp + "%", pp + "%", limit),
        ):
            out[row[0]] = (row[0], row[1] or "", row[2] or "")
        if len(out) >= limit:
            return list(out.values())

    # Then vendor-only prefix
    if vp and len(out) < limit:
        for row in cur.execute(
            """
            SELECT cpe_name_id, vendor, product
            FROM cpe
            WHERE deprecated=0
              AND vendor LIKE ?
            LIMIT ?
            """,
            (vp + "%", max(0, limit - len(out))),
        ):
            out.setdefault(row[0], (row[0], row[1] or "", row[2] or ""))
        if len(out) >= limit:
            return list(out.values())

    # Then product-only prefix
    if pp and len(out) < limit:
        for row in cur.execute(
            """
            SELECT cpe_name_id, vendor, product
            FROM cpe
            WHERE deprecated=0
              AND product LIKE ?
            LIMIT ?
            """,
            (pp + "%", max(0, limit - len(out))),
        ):
            out.setdefault(row[0], (row[0], row[1] or "", row[2] or ""))

    return list(out.values())


def _score_pair(
    msi_vendor: str | None,
    msi_prodname: str | None,
    cpe_vendor: str,
    cpe_product: str,
    method: str = "damerau_levenshtein",
) -> tuple[float, float, float]:
    mv = normalize_vendor(msi_vendor)
    # Normalize MSI product name then remove vendor token occurrences before scoring
    mp_raw = normalize_token(normalize_name(msi_prodname or ""))
    mp = mp_raw.replace(mv, "") if mv else mp_raw
    cv = normalize_token(cpe_vendor)
    cp = normalize_token(cpe_product)

    if method == "hamming":
        sim_fn = hamming_similarity_ratio
    elif method in ("indel", "insdel"):
        sim_fn = indel_similarity_ratio
    elif method == "jaro":
        sim_fn = jaro_similarity
    elif method in ("jaro_winkler", "jarowinkler", "jw", "winkler"):
        sim_fn = jaro_winkler_similarity
    elif method in ("levenshtein", "lev"):
        sim_fn = levenshtein_similarity_ratio
    elif method in ("osa", "optimal", "optimal_string_alignment"):
        sim_fn = osa_similarity_ratio
    elif method in ("prefix", "lcp"):
        sim_fn = prefix_similarity_ratio
    elif method in ("postfix", "suffix", "lcsuf"):
        sim_fn = postfix_similarity_ratio
    else:
        sim_fn = similarity_ratio

    v_sim = sim_fn(mv, cv) if mv and cv else 0.0
    p_sim = sim_fn(mp, cp) if mp and cp else 0.0
    # Vendor is used only for gating; total score is product-only
    total = PRODUCT_WEIGHT * p_sim
    return v_sim, p_sim, total


def assign_cpe_for_all(
    db_path: str = DB_PATH,
    top_k: int = 3,
    threshold: float = 0.7,
    vendor_gate: float = VENDOR_GATE_THRESHOLD,
    method: str = "damerau_levenshtein",
    print_results: bool = False,
) -> int:
    """
    Compute matches for all MSI products and upsert into msi_product_cpe.
    Returns number of products that received at least one match.
    """
    con = sqlite3.connect(db_path)
    try:
        cur = con.cursor()
        rows = list(
            cur.execute(
                "SELECT product_code, vendor, product_name, version_string FROM msi_products ORDER BY last_seen_utc DESC"
            )
        )
        matched_products = 0
        now = _now_utc_iso()

        for product_code, vendor, product_name, version_string in rows:
            # Aggregate Windows components as a single logical product 'Windows OS'
            if _is_windows_component(vendor, product_name, version_string):
                agg_vendor = "Microsoft"
                agg_name = "Windows"
                is_windows = True
            else:
                agg_vendor = vendor
                agg_name = product_name
                is_windows = False

            vp, pp = _candidate_prefixes(agg_vendor, agg_name)
            candidates = _fetch_cpe_candidates(con, vp, pp)
            if not candidates:
                if print_results:
                    print(f"[MATCH] {product_name or '(no name)'} | vendor={vendor or '?'} | candidates=0")
                continue

            scored = []
            for cid, cv, cp in candidates:
                vs, ps, total = _score_pair(agg_vendor, agg_name, cv or "", cp or "", method)
                # Gate by vendor similarity; exclude candidates that do not match vendor sufficiently
                if vs < vendor_gate:
                    continue
                scored.append((total, vs, ps, cid))

            scored.sort(reverse=True)
            # Filter by threshold and take top_k
            local_threshold = threshold
            # Relax threshold for Windows aggregation to allow matching windows vs windows_10/11
            if is_windows:
                local_threshold = min(threshold, 0.6)
            picked = [(t, vs, ps, cid) for (t, vs, ps, cid) in scored if t >= local_threshold][:top_k]
            # Replace previous matches for this product
            cur.execute("DELETE FROM msi_product_cpe WHERE product_code=?", (product_code,))
            if not picked:
                if print_results:
                    print(
                        f"[MATCH] {product_name or '(no name)'} | vendor={vendor or '?'} | candidates={len(candidates)} | picked=0 (method={method})"
                    )
                continue

            matched_products += 1
            first = True
            if print_results:
                print(
                    f"[MATCH] {product_name or '(no name)'} | vendor={vendor or '?'} | candidates={len(candidates)} | method={method}"
                )
            for t, vs, ps, cid in picked:
                # Lookup cpe_uri for denormalized storage
                cpe_uri_row = cur.execute(
                    "SELECT cpe_uri FROM cpe WHERE cpe_name_id=?",
                    (cid,),
                ).fetchone()
                cpe_uri_val = (cpe_uri_row[0] if cpe_uri_row and cpe_uri_row[0] else "")

                cur.execute(
                    """
                    INSERT INTO msi_product_cpe(
                        product_code, cpe_name_id, vendor_score, product_score, total_score, method, is_best, assigned_utc,
                        msi_app_name, cpe_uri
                    ) VALUES(?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(product_code, cpe_name_id) DO UPDATE SET
                        vendor_score=excluded.vendor_score,
                        product_score=excluded.product_score,
                        total_score=excluded.total_score,
                        method=excluded.method,
                        is_best=excluded.is_best,
                        assigned_utc=excluded.assigned_utc,
                        msi_app_name=excluded.msi_app_name,
                        cpe_uri=excluded.cpe_uri
                    """,
                    (
                        product_code,
                        cid,
                        vs,
                        ps,
                        t,
                        method,
                        1 if first else 0,
                        now,
                        ("Windows OS" if is_windows else (product_name or "")),
                        cpe_uri_val,
                    ),
                )
                first = False
                if print_results:
                    # Lookup CPE vendor/product for nicer output
                    c_row = cur.execute(
                        "SELECT vendor, product FROM cpe WHERE cpe_name_id=?", (cid,)
                    ).fetchone()
                    cv_out = (c_row[0] if c_row and c_row[0] else "")
                    cp_out = (c_row[1] if c_row and c_row[1] else "")
                    mark = " BEST" if t == picked[0][0] else ""
                    print(
                        f"  - total={t:.3f} (vendor={vs:.3f}, product={ps:.3f}) -> {cid} [{cv_out}:{cp_out}]{mark}"
                    )

        # --- Assign aggregated Windows OS pseudo-product ---
        try:
            # Ensure pseudo product exists in msi_products
            win_pc = "WINDOWS_OS_AGGREGATE"
            now = _now_utc_iso()
            # Choose the longest version candidate for better specificity
            cands = get_windows_version_candidates()
            cands_sorted = sorted(cands, key=lambda s: (-len(s), s))
            os_ver = cands_sorted[0] if cands_sorted else None
            norm_name = normalize_name("Windows OS")
            cur.execute(
                """
                INSERT INTO msi_products(
                    product_code, product_name, normalized_name, version_string, vendor, context, first_seen_utc, last_seen_utc
                ) VALUES(?,?,?,?,?,?,?,?)
                ON CONFLICT(product_code) DO UPDATE SET
                    product_name=excluded.product_name,
                    normalized_name=excluded.normalized_name,
                    version_string=excluded.version_string,
                    vendor=excluded.vendor,
                    context=excluded.context,
                    last_seen_utc=excluded.last_seen_utc
                """,
                (win_pc, "Windows OS", norm_name, os_ver, "Microsoft", 4, now, now),
            )

            # 1) Prefer exact Windows OS CPE derived from host
            picked_row = None
            derived_cpe = get_windows_cpe_candidate()
            if derived_cpe:
                row = cur.execute(
                    "SELECT cpe_name_id, cpe_uri FROM cpe WHERE deprecated=0 AND cpe_uri=?",
                    (derived_cpe,),
                ).fetchone()
                if not row:
                    # Fallback: match by vendor/product/version when exact URI missing
                    # Extract tokens from cpe_uri: cpe:2.3:o:microsoft:product:version:...
                    parts = derived_cpe.split(":")
                    if len(parts) >= 6:
                        product = parts[4]
                        version = parts[5]
                        row = cur.execute(
                            """
                            SELECT cpe_name_id, cpe_uri FROM cpe
                            WHERE deprecated=0 AND vendor='microsoft' AND product=? AND (version=? OR version='*')
                            ORDER BY CASE WHEN version=? THEN 0 ELSE 1 END, last_modified DESC
                            LIMIT 1
                            """,
                            (product, version, version),
                        ).fetchone()
                if row:
                    picked_row = row

            if picked_row:
                # Directly assign the derived CPE as BEST
                cid, cpe_uri_val = picked_row[0], picked_row[1]
                cur.execute("DELETE FROM msi_product_cpe WHERE product_code=?", (win_pc,))
                cur.execute(
                    """
                    INSERT INTO msi_product_cpe(
                        product_code, cpe_name_id, vendor_score, product_score, total_score, method, is_best, assigned_utc,
                        msi_app_name, cpe_uri
                    ) VALUES(?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(product_code, cpe_name_id) DO UPDATE SET
                        vendor_score=excluded.vendor_score,
                        product_score=excluded.product_score,
                        total_score=excluded.total_score,
                        method=excluded.method,
                        is_best=excluded.is_best,
                        assigned_utc=excluded.assigned_utc,
                        msi_app_name=excluded.msi_app_name,
                        cpe_uri=excluded.cpe_uri
                    """,
                    (
                        win_pc,
                        cid,
                        1.0,
                        1.0,
                        1.0,
                        method,
                        1,
                        now,
                        "Windows OS",
                        cpe_uri_val,
                    ),
                )
                if print_results:
                    print(f"[MATCH] Windows OS | derived CPE -> {cid} [{cpe_uri_val}]")
            else:
                # 2) Fallback: Compute match for aggregated vendor/name
                vp, pp = _candidate_prefixes("Microsoft", "Windows")
                candidates = _fetch_cpe_candidates(con, vp, pp)
                scored = []
                for cid, cv, cp in candidates:
                    vs, ps, total = _score_pair("Microsoft", "Windows", cv or "", cp or "", method)
                    if vs < vendor_gate:
                        continue
                    scored.append((total, vs, ps, cid))
                scored.sort(reverse=True)
                picked = [(t, vs, ps, cid) for (t, vs, ps, cid) in scored if t >= 0.6][:1]

                # Replace previous matches for pseudo product
                cur.execute("DELETE FROM msi_product_cpe WHERE product_code=?", (win_pc,))
                if picked:
                    t, vs, ps, cid = picked[0]
                    cpe_uri_row = cur.execute(
                        "SELECT cpe_uri FROM cpe WHERE cpe_name_id=?",
                        (cid,),
                    ).fetchone()
                    cpe_uri_val = (cpe_uri_row[0] if cpe_uri_row and cpe_uri_row[0] else "")
                    cur.execute(
                        """
                        INSERT INTO msi_product_cpe(
                            product_code, cpe_name_id, vendor_score, product_score, total_score, method, is_best, assigned_utc,
                            msi_app_name, cpe_uri
                        ) VALUES(?,?,?,?,?,?,?,?,?,?)
                        ON CONFLICT(product_code, cpe_name_id) DO UPDATE SET
                            vendor_score=excluded.vendor_score,
                            product_score=excluded.product_score,
                            total_score=excluded.total_score,
                            method=excluded.method,
                            is_best=excluded.is_best,
                            assigned_utc=excluded.assigned_utc,
                            msi_app_name=excluded.msi_app_name,
                            cpe_uri=excluded.cpe_uri
                        """,
                        (
                            win_pc,
                            cid,
                            vs,
                            ps,
                            t,
                            method,
                            1,
                            now,
                            "Windows OS",
                            cpe_uri_val,
                        ),
                    )
                    if print_results:
                        print(f"[MATCH] Windows OS | candidates={len(candidates)} | BEST total={t:.3f} vendor={vs:.3f} product={ps:.3f} -> {cid}")
        except Exception:
            # Do not fail overall assignment if aggregation fails
            pass

        con.commit()
        return matched_products
    finally:
        con.close()
