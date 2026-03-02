import sys
import sqlite3
import tkinter as tk
from tkinter import ttk, messagebox

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

from logic.normalized import normalize_name, normalize_vendor
from logic.os_version import version_matches_os, get_windows_version_candidates
from logic.os_version import get_windows_os_details, get_windows_cpe_candidate
from logic.match_cpe import assign_cpe_for_all
from db.registry import init_db, save_msi_rows
from logic.versioning import is_version_less, extract_cpe_version_from_criteria, normalize_version_string
from logic.versioning import is_version_less, extract_cpe_version_from_criteria, normalize_version_string

DB_PATH = "app-scanner.db"


def _parse_cli_args(argv: list[str]) -> tuple[bool, str, bool, bool]:
    assign_flag = any(arg == "--assign-cpe" for arg in argv)
    show_matches = any(arg == "--show-matches" for arg in argv)
    gui_flag = any(arg == "--gui" for arg in argv)
    sim_method = "damerau_levenshtein"
    for arg in argv:
        if arg.startswith("--sim=") or arg.startswith("--similarity="):
            val = arg.split("=", 1)[1].strip().lower()
            if val in ("dl", "damerau", "damerau_levenshtein"):
                sim_method = "damerau_levenshtein"
            elif val in ("osa", "optimal", "optimal_string_alignment"):
                sim_method = "osa"
            elif val in ("hamming", "ham"):
                sim_method = "hamming"
            elif val in ("indel", "insdel"):
                sim_method = "indel"
            elif val in ("jaro",):
                sim_method = "jaro"
            elif val in ("jaro-winkler", "jarowinkler", "jw", "winkler"):
                sim_method = "jaro_winkler"
            elif val in ("levenshtein", "lev"):
                sim_method = "levenshtein"
            elif val in ("prefix", "lcp"):
                sim_method = "prefix"
            elif val in ("postfix", "suffix", "lcsuf"):
                sim_method = "postfix"
    return assign_flag, sim_method, show_matches, gui_flag


def _inventory_and_save(db_path: str = DB_PATH) -> int:
    # Local import to avoid failing on non-Windows when only OS info is requested
    from logic.msi import enum_msi_products
    rows = enum_msi_products(all_users=True)
    for row in rows:
        row["normalized_name"] = normalize_name(row.get("product_name"))
    save_msi_rows(rows, db_path)
    return len(rows)


def _is_windows_component(vendor: str | None, product_name: str | None, version: str | None) -> bool:
    # Version-based rule (requested): version matches OS version
    try:
        if version_matches_os(version):
            return True
    except Exception:
        pass
    # Fallback heuristic by vendor/name
    v = normalize_vendor(vendor)
    if v != "microsoft":
        return False
    name = (product_name or "").lower()
    return "windows" in name


def _fetch_results(db_path: str = DB_PATH) -> list[dict]:
    con = sqlite3.connect(db_path)
    try:
        con.row_factory = sqlite3.Row
        # Load MSI products to split Windows components
        prows = list(
            con.execute(
                "SELECT product_code, product_name, version_string, vendor, last_seen_utc FROM msi_products"
            )
        )
        win_pcodes: set[str] = set()
        nonwin_pcodes: set[str] = set()
        for pc, pname, ver, vendor, _ in prows:
            if _is_windows_component(vendor, pname, ver):
                win_pcodes.add(pc)
            else:
                nonwin_pcodes.add(pc)

        out: list[dict] = []

        # Non-Windows rows: compute filtered CVEs per product and include assigned CPE
        if nonwin_pcodes:
            placeholders = ",".join(["?"] * len(nonwin_pcodes))
            sql = (
                "SELECT m.product_code, m.product_name AS app_name, m.version_string AS version, "
                "COALESCE(mpc.cpe_uri, c.cpe_uri) AS cpe_uri "
                "FROM msi_products m "
                "LEFT JOIN msi_product_cpe mpc ON mpc.product_code = m.product_code AND mpc.is_best=1 "
                "LEFT JOIN cpe c ON c.cpe_name_id = mpc.cpe_name_id "
                "WHERE m.product_code IN (" + placeholders + ") "
                "ORDER BY (m.last_seen_utc IS NULL) ASC, m.last_seen_utc DESC"
            )
            cur = con.execute(sql, tuple(nonwin_pcodes))
            for r in cur.fetchall():
                pc = r["product_code"]
                app_name = r["app_name"] or "(no name)"
                ver = r["version"] or "?"
                cpe_uri = r["cpe_uri"] or ""
                filtered = _compute_filtered_cves(con, pc, ver)
                out.append(
                    {
                        "app_name": app_name,
                        "version": ver,
                        "cpe": cpe_uri,
                        "cve_ids": ", ".join(sorted(filtered)),
                    }
                )

        # Aggregated Windows OS row
        if win_pcodes:
            # Prefer the dedicated aggregate product if present
            placeholders = ",".join(["?"] * len(win_pcodes))
            # 1) Try pseudo product assignment first for CPE
            sql_agg = (
                "SELECT COALESCE(mpc.cpe_uri, c.cpe_uri) AS uri "
                "FROM msi_products m "
                "LEFT JOIN msi_product_cpe mpc ON mpc.product_code = m.product_code AND mpc.is_best=1 "
                "LEFT JOIN cpe c ON c.cpe_name_id = mpc.cpe_name_id "
                "WHERE m.product_code='WINDOWS_OS_AGGREGATE'"
            )
            cur = con.execute(sql_agg)
            row_agg = cur.fetchone()
            agg_cpe = row_agg[0] if row_agg and row_agg[0] else None

            # Fetch version from pseudo product if available; else from OS candidates
            agg_ver = None
            cur = con.execute(
                "SELECT version_string FROM msi_products WHERE product_code='WINDOWS_OS_AGGREGATE'"
            )
            row_ver = cur.fetchone()
            if row_ver and row_ver[0]:
                agg_ver = row_ver[0]
            else:
                cands = get_windows_version_candidates()
                if cands:
                    agg_ver = sorted(cands, key=lambda s: (-len(s), s))[0]

            # Fallback: pick most frequent assigned CPE among Windows components
            if not agg_cpe:
                sql_cpe = (
                    "SELECT COALESCE(mpc.cpe_uri, c.cpe_uri) AS uri, COUNT(1) AS cnt "
                    "FROM msi_product_cpe mpc "
                    "LEFT JOIN cpe c ON c.cpe_name_id = mpc.cpe_name_id "
                    "WHERE mpc.is_best=1 AND mpc.product_code IN (" + placeholders + ") "
                    "GROUP BY uri ORDER BY cnt DESC"
                )
                cur = con.execute(sql_cpe, tuple(win_pcodes))
                rows_cpe = cur.fetchall()
                if not agg_cpe:
                    agg_cpe = rows_cpe[0][0] if rows_cpe else ""

            # Version-aware CVE filtering for the aggregate pseudo product
            filtered = _compute_filtered_cves(con, "WINDOWS_OS_AGGREGATE", agg_ver or "")

            out.insert(0, {  # show Windows first
                "app_name": "Windows OS",
                "version": agg_ver or "?",
                "cpe": agg_cpe or "",
                "cve_ids": ", ".join(sorted(filtered)),
            })

        return out
    finally:
        con.close()


def _shorten_cpe_uri(raw: str | None) -> str | None:
    if raw is None:
        return None
    s = (raw or "").strip()
    if not s or s.lower() == "null":
        return None
    if s.startswith("cpe:2.3:"):
        parts = s.split(":")
        if len(parts) >= 5:
            return ":".join(parts[:5])
        return s
    if s.startswith("cpe:/"):
        parts = s.split(":")
        if len(parts) >= 4:
            return ":".join(parts[:4])
        return s
    return s


def _compute_filtered_cves(con: sqlite3.Connection, product_code: str, installed_version_raw: str | None) -> set[str]:
    """Return set of CVE IDs judged 'possibly vulnerable' via version comparison.

    Logic:
    - Use assigned CPE (best) for part/vendor/product context.
    - If vulnerabilities_cpe has a version_end, compare installed < version_end → include CVE.
    - Else if criteria encodes an exact version, compare installed < version → include CVE.
    - Additionally, if installed < max version in CPE dictionary for the same part/vendor/product, include all CVEs for that product.
    """
    filtered: set[str] = set()
    installed_ver = normalize_version_string(installed_version_raw) or ""

    cur = con.execute(
        """
        SELECT c.part, c.vendor, c.product, COALESCE(mpc.cpe_uri, c.cpe_uri) AS cpe_uri
        FROM msi_product_cpe mpc
        LEFT JOIN cpe c ON c.cpe_name_id = mpc.cpe_name_id
        WHERE mpc.product_code=? AND mpc.is_best=1
        LIMIT 1
        """,
        (product_code,),
    )
    row = cur.fetchone()
    if not row or not row[0] or not row[1] or not row[2]:
        return filtered
    part, vendor, product, _ = row

    # Range-aware inclusion
    sql_vc = (
        "SELECT v.cve_id, vc.version_start, vc.version_end, vc.criteria "
        "FROM vulnerabilities_cpe vc "
        "LEFT JOIN vulnerabilities v ON v.cve_id = vc.cve_id "
        "WHERE vc.vulnerable=1 AND vc.vendor=? AND vc.product=?"
    )
    for cve_id, vstart, vend, criteria in con.execute(sql_vc, (vendor, product)):
        threshold = None
        if vend:
            threshold = vend
        else:
            t = extract_cpe_version_from_criteria(criteria)
            if t:
                threshold = t
        if threshold and installed_ver:
            lt = is_version_less(installed_ver, threshold)
            if lt is True:
                filtered.add(cve_id)

    # Conservative rule via CPE dictionary maximum version
    max_cpe_ver = None
    sql_cpe = (
        "SELECT version FROM cpe WHERE deprecated=0 AND part=? AND vendor=? AND product=?"
    )
    for (ver,) in con.execute(sql_cpe, (part, vendor, product)):
        if ver and ver not in ("*", "-"):
            if not max_cpe_ver or is_version_less(max_cpe_ver, ver):
                max_cpe_ver = ver
    if installed_ver and max_cpe_ver and is_version_less(installed_ver, max_cpe_ver):
        sql_all = (
            "SELECT DISTINCT v.cve_id FROM vulnerabilities_cpe vc "
            "LEFT JOIN vulnerabilities v ON v.cve_id = vc.cve_id "
            "WHERE vc.vulnerable=1 AND vc.vendor=? AND vc.product=?"
        )
        for (cid,) in con.execute(sql_all, (vendor, product)):
            filtered.add(cid)

    return filtered


def _evaluate_matching(db_path: str = DB_PATH) -> tuple[int, int, int, float | None, float | None, float | None, int, int, float | None]:
    con = sqlite3.connect(db_path)
    try:
        # Identify Windows-aggregated product codes to exclude from FAR
        win_pcodes: set[str] = set()
        try:
            con.row_factory = None
            for pc, pname, ver, vendor in con.execute(
                "SELECT product_code, product_name, version_string, vendor FROM msi_products"
            ):
                if _is_windows_component(vendor, pname, ver):
                    win_pcodes.add(pc)
        except Exception:
            win_pcodes = set()
        con.row_factory = sqlite3.Row
        # Load ground truth for all apps (including those without CPE)
        truth: dict[str, str | None] = {}
        for pc, uri in con.execute(
            "SELECT product_code, cpe_uri FROM msi_truth_expected"
        ):
            truth[pc] = uri if uri is not None else None

        # Load predictions for is_best=1; prefer denormalized cpe_uri, else reconstruct
        preds: dict[str, str | None] = {}
        sql = (
            "SELECT mpc.product_code, "
            "COALESCE(mpc.cpe_uri, 'cpe:2.3:' || c.part || ':' || c.vendor || ':' || c.product) AS pred_uri "
            "FROM msi_product_cpe mpc "
            "LEFT JOIN cpe c ON c.cpe_name_id = mpc.cpe_name_id "
            "WHERE mpc.is_best = 1"
        )
        for pc, pred_uri in con.execute(sql):
            preds[pc] = pred_uri

        tp = fp = fn = 0
        neg_total = 0
        neg_assigned = 0
        for pc, t_uri in truth.items():
            p_uri = preds.get(pc)

            if t_uri is not None:
                t = _shorten_cpe_uri(t_uri)
                p = _shorten_cpe_uri(p_uri) if p_uri is not None else None
                if p is None:
                    fn += 1
                elif p == t:
                    tp += 1
                else:
                    fp += 1
            else:
                # Exclude products aggregated into Windows OS from FAR
                if pc in win_pcodes:
                    continue
                neg_total += 1
                p = _shorten_cpe_uri(p_uri) if p_uri is not None else None
                if p is not None:
                    neg_assigned += 1

        acc = (tp / (tp + fp + fn)) if (tp + fp + fn) else None
        prec = (tp / (tp + fp)) if (tp + fp) else None
        rec = (tp / (tp + fn)) if (tp + fn) else None
        far = (neg_assigned / neg_total) if neg_total else None
        return tp, fp, fn, acc, prec, rec, neg_total, neg_assigned, far
    finally:
        con.close()


def _fetch_user_results(db_path: str = DB_PATH) -> list[dict]:
    """Return rows for end-user UI: app name, version, CVE IDs, and references.

    References are extracted from vulnerabilities.raw_json for listed CVEs.
    """
    import json

    con = sqlite3.connect(db_path)
    try:
        con.row_factory = sqlite3.Row

        # Partition product codes by Windows aggregation logic
        prows = list(
            con.execute(
                "SELECT product_code, product_name, version_string, vendor, last_seen_utc FROM msi_products"
            )
        )
        win_pcodes: set[str] = set()
        nonwin_pcodes: set[str] = set()
        for pc, pname, ver, vendor, _ in prows:
            if _is_windows_component(vendor, pname, ver):
                win_pcodes.add(pc)
            else:
                nonwin_pcodes.add(pc)

        # Collect base rows per product_code (no CVEs yet)
        app_rows: list[dict] = []

        # Non-Windows entries
        if nonwin_pcodes:
            placeholders = ",".join(["?"] * len(nonwin_pcodes))
            sql = (
                """
                SELECT m.product_code, m.product_name AS app_name, m.version_string AS version,
                       GROUP_CONCAT(DISTINCT v.cve_id) AS cve_ids
                FROM msi_products m
                LEFT JOIN msi_product_cpe mpc
                    ON mpc.product_code = m.product_code AND mpc.is_best=1
                LEFT JOIN cpe c
                    ON c.cpe_name_id = mpc.cpe_name_id
                LEFT JOIN vulnerabilities_cpe vc
                    ON vc.vendor = c.vendor AND vc.product = c.product AND vc.vulnerable = 1
                LEFT JOIN vulnerabilities v
                    ON v.cve_id = vc.cve_id
                WHERE m.product_code IN ("""
                + placeholders
                + ")\n"
                + "GROUP BY m.product_code\n"
                + "ORDER BY (m.last_seen_utc IS NULL) ASC, m.last_seen_utc DESC"
            )
            cur = con.execute(sql, tuple(nonwin_pcodes))
            for r in cur.fetchall():
                app_rows.append(
                    {
                        "product_code": r["product_code"],
                        "app_name": r["app_name"] or "(no name)",
                        "version": r["version"] or "?",
                    }
                )
                # CVEs will be determined by version-aware filtering later

        # Aggregated Windows OS row
        if win_pcodes:
            placeholders = ",".join(["?"] * len(win_pcodes))
            # Version
            agg_ver = None
            cur = con.execute(
                "SELECT version_string FROM msi_products WHERE product_code='WINDOWS_OS_AGGREGATE'"
            )
            row_ver = cur.fetchone()
            if row_ver and row_ver[0]:
                agg_ver = row_ver[0]
            else:
                cands = get_windows_version_candidates()
                if cands:
                    agg_ver = sorted(cands, key=lambda s: (-len(s), s))[0]

            # Insert Windows OS first
            app_rows.insert(
                0,
                {
                    "product_code": "WINDOWS_OS_AGGREGATE",
                    "app_name": "Windows OS",
                    "version": agg_ver or "?",
                },
            )
        # Build final rows with version-aware CVE filtering per app
        out: list[dict] = []
        for r in app_rows:
            pc = r["product_code"]
            installed_ver = r["version"]
            filtered_cve_ids = _compute_filtered_cves(con, pc, installed_ver)

            # Fetch references for the filtered set
            refs_by_cve: dict[str, list[str]] = {}
            if filtered_cve_ids:
                ph = ",".join(["?"] * len(filtered_cve_ids))
                cur = con.execute(
                    "SELECT cve_id, raw_json FROM vulnerabilities WHERE cve_id IN (" + ph + ")",
                    tuple(filtered_cve_ids),
                )
                for cve_id, raw in cur.fetchall():
                    urls: list[str] = []
                    try:
                        obj = json.loads(raw) if raw else None
                        if obj:
                            refs = []
                            rnode = obj.get("references") if isinstance(obj, dict) else None
                            if isinstance(rnode, dict):
                                refs = rnode.get("references") or []
                            elif isinstance(rnode, list):
                                refs = rnode
                            for it in refs:
                                if isinstance(it, dict):
                                    u = it.get("url") or it.get("urlAddress") or it.get("name")
                                    if u:
                                        urls.append(str(u))
                    except Exception:
                        pass
                    # unique preserve order
                    seen = set()
                    uniq_urls = []
                    for u in urls:
                        if u not in seen:
                            seen.add(u)
                            uniq_urls.append(u)
                    refs_by_cve[cve_id] = uniq_urls

            cves_sorted = sorted(filtered_cve_ids)
            ref_agg: list[str] = []
            seen = set()
            for cid in cves_sorted:
                for url in refs_by_cve.get(cid, []):
                    if url not in seen:
                        seen.add(url)
                        ref_agg.append(url)
            ref_str = ", ".join(ref_agg[:8])
            out.append(
                {
                    "app_name": r["app_name"],
                    "version": r["version"],
                    "cve_ids": ", ".join(cves_sorted),
                    "references": ref_str,
                }
            )

        return out
    finally:
        con.close()


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("App Scanner - CPE Assignment")
        self.geometry("960x540")
        self.minsize(800, 400)

        self.sim_method = tk.StringVar(value="damerau_levenshtein")
        self.show_matches = tk.BooleanVar(value=False)
        self.ui_mode = tk.StringVar(value="developer")  # developer | user

        self._build_widgets()
        init_db(DB_PATH)
        try:
            _inventory_and_save(DB_PATH)
        except Exception:
            pass
        self.refresh_results()
        self.update_metrics()

    def _build_widgets(self):
        top = ttk.Frame(self)
        top.pack(fill=tk.X, padx=8, pady=8)

        ttk.Label(top, text="モード:").pack(side=tk.LEFT)
        mode_cb = ttk.Combobox(
            top,
            textvariable=self.ui_mode,
            state="readonly",
            values=["developer", "user"],
            width=10,
        )
        mode_cb.pack(side=tk.LEFT, padx=(6, 12))
        mode_cb.bind("<<ComboboxSelected>>", lambda e: self.on_mode_change())

        ttk.Label(top, text="計算手法:").pack(side=tk.LEFT)
        cb = ttk.Combobox(
            top,
            textvariable=self.sim_method,
            state="readonly",
            values=[
                "damerau_levenshtein",
                "osa",
                "levenshtein",
                "hamming",
                "indel",
                "jaro",
                "jaro_winkler",
                "prefix",
                "postfix",
            ],
            width=22,
        )
        cb.pack(side=tk.LEFT, padx=(6, 12))

        chk = ttk.Checkbutton(top, text="ターミナルに表示", variable=self.show_matches)
        chk.pack(side=tk.LEFT, padx=(0, 12))

        btn_scan = ttk.Button(top, text="スキャン", command=self.on_scan)
        btn_scan.pack(side=tk.LEFT)

        btn_assign = ttk.Button(top, text="CPE マッチング", command=self.on_assign)
        btn_assign.pack(side=tk.LEFT, padx=(8, 0))

        btn_refresh = ttk.Button(top, text="更新", command=self.refresh_results)
        btn_refresh.pack(side=tk.LEFT, padx=(8, 0))

        btn_osver = ttk.Button(top, text="OSバージョン候補を表示", command=self.on_show_os_versions)
        btn_osver.pack(side=tk.LEFT, padx=(8, 0))

        # Build initial tree for current mode
        cols = self._columns_for_mode()
        # Metrics bar
        metrics_frame = ttk.Frame(self)
        metrics_frame.pack(fill=tk.X, padx=8, pady=(0, 6))
        ttk.Label(metrics_frame, text="評価:").pack(side=tk.LEFT)
        self.metrics_var = tk.StringVar(value="-")
        self.metrics_label = ttk.Label(metrics_frame, textvariable=self.metrics_var)
        self.metrics_label.pack(side=tk.LEFT, padx=(6, 0))

        tree_frame = ttk.Frame(self)
        tree_frame.pack(fill=tk.BOTH, expand=True, padx=8, pady=(0, 8))

        self.tree_frame = tree_frame
        self._build_tree_widget()

    def _columns_for_mode(self) -> tuple[str, ...]:
        if self.ui_mode.get() == "user":
            return ("app", "version", "cves", "refs")
        return ("app", "version", "cpe", "cves")

    def _build_tree_widget(self):
        # Destroy existing tree if present
        for w in self.tree_frame.winfo_children():
            w.destroy()
        cols = self._columns_for_mode()
        self.tree = ttk.Treeview(self.tree_frame, columns=cols, show="headings", selectmode="browse")

        # Headings
        self.tree.heading("app", text="Application")
        self.tree.heading("version", text="Version")
        if self.ui_mode.get() == "user":
            self.tree.heading("cves", text="CVE IDs")
            self.tree.heading("refs", text="References")
        else:
            self.tree.heading("cpe", text="Assigned CPE")
            self.tree.heading("cves", text="CVE IDs (if any)")

        # Columns width
        self.tree.column("app", width=260, anchor=tk.W)
        self.tree.column("version", width=120, anchor=tk.W)
        if self.ui_mode.get() == "user":
            self.tree.column("cves", width=200, anchor=tk.W)
            self.tree.column("refs", width=420, anchor=tk.W)
        else:
            self.tree.column("cpe", width=380, anchor=tk.W)
            self.tree.column("cves", width=260, anchor=tk.W)

        vsb = ttk.Scrollbar(self.tree_frame, orient="vertical", command=self.tree.yview)
        hsb = ttk.Scrollbar(self.tree_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscroll=vsb.set, xscroll=hsb.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        self.tree_frame.rowconfigure(0, weight=1)
        self.tree_frame.columnconfigure(0, weight=1)
        
        # Bind interactions for user mode
        if self.ui_mode.get() == "user":
            self.tree.bind("<Double-1>", self._on_tree_double_click)
            self.tree.bind("<Control-c>", self._on_copy_cves)
            # Context menu
            self._ctx_menu = tk.Menu(self.tree, tearoff=0)
            self._ctx_menu.add_command(label="Open first reference", command=self._open_first_reference)
            self._ctx_menu.add_command(label="Copy CVE IDs", command=self._copy_cves)
            self._ctx_menu.add_command(label="Copy References", command=self._copy_refs)
            self.tree.bind("<Button-3>", self._show_context_menu)

    def _get_selected_item(self):
        sel = self.tree.selection()
        if not sel:
            return None
        item_id = sel[0]
        vals = self.tree.item(item_id, "values")
        cols = self._columns_for_mode()
        return {cols[i]: (vals[i] if i < len(vals) else "") for i in range(len(cols))}

    def _open_first_reference(self):
        try:
            import webbrowser
            row = self._get_selected_item()
            if not row:
                return
            refs = (row.get("refs") or "").split(", ")
            first = next((u for u in refs if u), None)
            if first:
                webbrowser.open(first)
        except Exception:
            pass

    def _copy_to_clipboard(self, text: str):
        try:
            self.clipboard_clear()
            self.clipboard_append(text)
        except Exception:
            pass

    def _copy_cves(self):
        row = self._get_selected_item()
        if not row:
            return
        self._copy_to_clipboard(row.get("cves") or "")

    def _copy_refs(self):
        row = self._get_selected_item()
        if not row:
            return
        self._copy_to_clipboard(row.get("refs") or "")

    def _show_context_menu(self, event):
        try:
            self._ctx_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self._ctx_menu.grab_release()

    def _on_tree_double_click(self, event):
        # Open first reference on double-click
        self._open_first_reference()

    def _on_copy_cves(self, event):
        # Ctrl+C copies CVE IDs in user mode
        self._copy_cves()
        return "break"
        
    def on_mode_change(self):
        self._build_tree_widget()
        self.refresh_results()

    def on_scan(self):
        try:
            init_db(DB_PATH)
            n = _inventory_and_save(DB_PATH)
            messagebox.showinfo("Inventory", f"Enumerated and saved {n} MSI products.")
        except Exception as e:
            messagebox.showerror("Inventory error", str(e))
        finally:
            self.refresh_results()

    def on_assign(self):
        try:
            init_db(DB_PATH)
            matched = assign_cpe_for_all(
                DB_PATH,
                method=self.sim_method.get(),
                print_results=self.show_matches.get(),
            )
            # Evaluate right after assignment
            self.update_metrics()
            messagebox.showinfo(
                "Assign CPE",
                f"Assigned CPE matches for {matched} products (sim={self.sim_method.get()}).",
            )
        except Exception as e:
            messagebox.showerror("Assign error", str(e))
        finally:
            self.refresh_results()

    def on_show_os_versions(self):
        try:
            cands = get_windows_version_candidates()
            if not cands:
                messagebox.showinfo("OSバージョン候補", "OSバージョン候補が取得できませんでした（非Windows環境か権限不足の可能性）。")
                return
            msg = "\n".join(cands)
            messagebox.showinfo("OSバージョン候補", msg)
        except Exception as e:
            messagebox.showerror("OSバージョン取得エラー", str(e))

    def refresh_results(self):
        for i in self.tree.get_children():
            self.tree.delete(i)
        try:
            if self.ui_mode.get() == "user":
                rows = _fetch_user_results(DB_PATH)
                for r in rows:
                    self.tree.insert(
                        "",
                        tk.END,
                        values=(r["app_name"], r["version"], r["cve_ids"], r["references"]),
                    )
            else:
                rows = _fetch_results(DB_PATH)
                for r in rows:
                    self.tree.insert(
                        "",
                        tk.END,
                        values=(r["app_name"], r["version"], r["cpe"], r["cve_ids"]),
                    )
            # Keep metrics fresh
            self.update_metrics()
        except Exception as e:
            messagebox.showerror("Load error", str(e))

    def update_metrics(self):
        try:
            tp, fp, fn, acc, prec, rec, neg_total, neg_assigned, far = _evaluate_matching(DB_PATH)
            def fmt(x: float | None) -> str:
                return f"{x:.4f}" if x is not None else "NA"
            self.metrics_var.set(
                f"正解率 {fmt(acc)} / 適合率 {fmt(prec)} / 再現率 {fmt(rec)} / 誤検出率 {fmt(far)}  "
                f"(TP {tp}  FP {fp}  FN {fn}  NegTotal {neg_total}  NegAssigned {neg_assigned})"
            )
        except Exception:
            self.metrics_var.set("評価データなし")


if __name__ == "__main__":
    init_db(DB_PATH)
    assign_flag, sim_method, show_matches, gui_flag = _parse_cli_args(sys.argv[1:])
    # Quick utility: show OS info and derived Windows CPE
    if any(a == "--show-os-info" for a in sys.argv[1:]):
        try:
            details = get_windows_os_details()
            derived = get_windows_cpe_candidate()
            print("Windows OS details:")
            print(details if details is not None else "(Not available: non-Windows or access denied)")
            print("Derived CPE:")
            print(derived or "(None)")
        except Exception as e:
            print("OS info error:", e)
        sys.exit(0)
    if (assign_flag or any(
        a.startswith("--sim=") or a.startswith("--similarity=") or a == "--show-matches" for a in sys.argv[1:]
    )) and not gui_flag:
        from logic.msi import enum_msi_products
        msi_rows = enum_msi_products(all_users=True)
        for row in msi_rows:
            row["normalized_name"] = normalize_name(row.get("product_name"))
        save_msi_rows(msi_rows, DB_PATH)
        if assign_flag:
            matched = assign_cpe_for_all(DB_PATH, method=sim_method, print_results=show_matches)
            print(f"Assigned CPE matches for {matched} products (sim={sim_method}).")
            # Also evaluate in CLI mode
            tp, fp, fn, acc, prec, rec, neg_total, neg_assigned, far = _evaluate_matching(DB_PATH)
            def _fmt(x):
                return f"{x:.4f}" if x is not None else "NA"
            print(
                "Evaluation: TP=%d FP=%d FN=%d | 正解率=%s 適合率=%s 再現率=%s FAR=%s | NegTotal=%d NegAssigned=%d"
                % (tp, fp, fn, _fmt(acc), _fmt(prec), _fmt(rec), _fmt(far), neg_total, neg_assigned)
            )
        for r in msi_rows:
            ctx = r["context"]
            ctx_label = {1: "USERMANAGED", 2: "USERUNMANAGED", 4: "MACHINE"}.get(ctx, str(ctx))
            print(
                f"{r['product_name'] or '(no name)'}  "
                f"Version: {r['version_string'] or '?'}  "
                f"Vendor: {r['vendor'] or '?'}  "
                f"[{ctx_label}]  ProductCode: {r['product_code']}\n"
            )
    else:
        app = App()
        app.mainloop()
