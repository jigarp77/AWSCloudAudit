"""
CloudAudit Pro — XLSX Reporter
Generates a FinOps-ready Excel workbook:
- Summary tab with org metrics
- One tab per module with full finding data
- PivotTable-ready format
- Cost savings sorted descending
"""
from __future__ import annotations
from datetime import datetime, timezone
from pathlib import Path

import openpyxl
from openpyxl.styles import (
    PatternFill, Font, Alignment, Border, Side, GradientFill
)
from openpyxl.utils import get_column_letter

from cloudaudit.models import OrgScanResult, Severity, Module


# ── Color palette ─────────────────────────────────────────────────────────────
COLORS = {
    "CRITICAL": "FFEF4444",
    "HIGH":     "FFF97316",
    "MEDIUM":   "FFF59E0B",
    "LOW":      "FF3B82F6",
    "INFO":     "FF6B7280",
    "header":   "FF0F172A",
    "subheader":"FF1E293B",
    "green":    "FF22C55E",
    "surface":  "FF1E293B",
    "bg":       "FF050912",
}

SEV_FILL = {
    sev: PatternFill(fill_type="solid", fgColor=color)
    for sev, color in COLORS.items() if sev in ("CRITICAL","HIGH","MEDIUM","LOW","INFO")
}

HEADER_FILL    = PatternFill(fill_type="solid", fgColor="FF0F172A")
SUBHEADER_FILL = PatternFill(fill_type="solid", fgColor="FF1E293B")
HEADER_FONT    = Font(bold=True, color="FFE2E8F0", size=10)
SUBHEADER_FONT = Font(bold=True, color="FF64748B", size=9)
CELL_FONT      = Font(color="FFE2E8F0", size=9)
SAVINGS_FONT   = Font(bold=True, color="FF22C55E", size=9)
WRAP_ALIGN     = Alignment(wrap_text=True, vertical="top")


def _write_header_row(ws, row: int, columns: list[str]) -> None:
    for col, label in enumerate(columns, start=1):
        cell = ws.cell(row=row, column=col, value=label)
        cell.fill = SUBHEADER_FILL
        cell.font = SUBHEADER_FONT
        cell.alignment = WRAP_ALIGN


def _auto_col_widths(ws) -> None:
    for col in ws.columns:
        max_len = 0
        col_letter = get_column_letter(col[0].column)
        for cell in col:
            try:
                val = str(cell.value or "")
                max_len = max(max_len, min(len(val), 60))
            except Exception:
                pass
        ws.column_dimensions[col_letter].width = max(max_len + 2, 10)


def generate_xlsx(result: OrgScanResult, output_path: str, company_name: str = "My Organization") -> str:
    wb = openpyxl.Workbook()
    wb.remove(wb.active)  # Remove default sheet

    _write_summary_tab(wb, result, company_name)
    _write_findings_tab(wb, result, "All Findings", None)

    for module in Module:
        module_findings = [f for f in result.active_findings if f.module == module]
        if module_findings:
            tab_name = module.value.replace("_", " ").title()[:31]
            _write_findings_tab(wb, result, tab_name, module)

    _write_account_tab(wb, result)

    wb.save(output_path)
    return output_path


def _write_summary_tab(wb, result: OrgScanResult, company_name: str) -> None:
    ws = wb.create_sheet("Summary", 0)
    ws.sheet_properties.tabColor = "22C55E"

    # Title
    ws.merge_cells("A1:G1")
    title = ws["A1"]
    title.value = f"CloudAudit Pro — {company_name} — Run {result.manifest.run_id}"
    title.font = Font(bold=True, color="FFE2E8F0", size=14)
    title.fill = HEADER_FILL
    title.alignment = Alignment(horizontal="center", vertical="center")
    ws.row_dimensions[1].height = 28

    ws.merge_cells("A2:G2")
    date_cell = ws["A2"]
    date_cell.value = f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}"
    date_cell.font = Font(color="FF64748B", size=9)
    date_cell.fill = SUBHEADER_FILL
    date_cell.alignment = Alignment(horizontal="center")

    # Metrics section
    metrics = [
        ("Org Risk Score",        result.org_risk_score,               ""),
        ("Total Active Findings", len(result.active_findings),          ""),
        ("CRITICAL Findings",     result.critical_count,               "⚠"),
        ("HIGH Findings",         result.high_count,                   ""),
        ("Monthly Savings Opportunity", f"${result.total_monthly_savings:,.2f}", ""),
        ("Annual Savings Opportunity",  f"${result.total_monthly_savings*12:,.2f}", ""),
        ("Accounts Scanned",      len(result.account_results),          ""),
        ("Run ID",                result.manifest.run_id,               ""),
        ("Prior Run",             result.manifest.prior_run_id or "First run", ""),
        ("NEW Findings",          result.delta.get("new", 0),          "🔴"),
        ("PERSISTENT Findings",   result.delta.get("persistent", 0),   "🟡"),
        ("RESOLVED Findings",     result.delta.get("resolved", 0),     "🟢"),
    ]

    ws.cell(row=4, column=1, value="Metric").font = SUBHEADER_FONT
    ws.cell(row=4, column=1).fill = SUBHEADER_FILL
    ws.cell(row=4, column=2, value="Value").font = SUBHEADER_FONT
    ws.cell(row=4, column=2).fill = SUBHEADER_FILL

    for i, (label, val, icon) in enumerate(metrics, start=5):
        label_cell = ws.cell(row=i, column=1, value=f"{icon} {label}".strip())
        val_cell   = ws.cell(row=i, column=2, value=val)
        label_cell.font = Font(color="FF94A3B8", size=9)
        val_cell.font   = Font(bold=True, color="FFE2E8F0", size=9)
        if "CRITICAL" in label and isinstance(val, int) and val > 0:
            val_cell.fill = SEV_FILL["CRITICAL"]
        elif "Savings" in label:
            val_cell.font = SAVINGS_FONT

    # Severity breakdown
    row = 4
    ws.cell(row=row, column=4, value="Severity").font = SUBHEADER_FONT
    ws.cell(row=row, column=4).fill = SUBHEADER_FILL
    ws.cell(row=row, column=5, value="Count").font = SUBHEADER_FONT
    ws.cell(row=row, column=5).fill = SUBHEADER_FILL

    sev_counts = {s.value: 0 for s in Severity}
    for f in result.active_findings:
        sev_counts[f.severity.value] += 1

    for i, (sev, cnt) in enumerate(sev_counts.items(), start=5):
        s_cell = ws.cell(row=row + i - 4, column=4, value=sev)
        c_cell = ws.cell(row=row + i - 4, column=5, value=cnt)
        s_cell.fill = SEV_FILL.get(sev, SUBHEADER_FILL)
        s_cell.font = Font(bold=True, color="FF050912", size=9)
        c_cell.font = Font(bold=True, color="FFE2E8F0", size=9)

    ws.column_dimensions["A"].width = 35
    ws.column_dimensions["B"].width = 25
    ws.column_dimensions["D"].width = 15
    ws.column_dimensions["E"].width = 10


def _write_findings_tab(wb, result: OrgScanResult, tab_name: str, module) -> None:
    ws = wb.create_sheet(tab_name)

    COLS = [
        "Finding ID", "Check ID", "Severity", "Status", "Module",
        "Account", "Account ID", "Region", "Resource Type", "Resource ID",
        "Title", "Description", "Monthly Cost Impact ($)",
        "Effort", "Compliance Controls", "Well-Arch Pillar",
        "First Seen", "Last Seen", "Suppressed",
        "CLI Fix", "Console Fix",
    ]

    _write_header_row(ws, 1, COLS)
    ws.row_dimensions[1].height = 18

    findings = result.active_findings
    if module is not None:
        findings = [f for f in findings if f.module == module]

    # Sort: severity weight desc, then cost impact asc (biggest savings first)
    findings = sorted(findings, key=lambda f: (-f.severity.weight, f.monthly_cost_impact))

    for row_idx, f in enumerate(findings, start=2):
        data = [
            f.finding_id,
            f.check_id,
            f.severity.value,
            f.status.value,
            f.module.value,
            f.account_name,
            f.account_id,
            f.region,
            f.resource_type,
            f.resource_id,
            f.title,
            f.description,
            round(f.monthly_cost_impact, 2),
            f.remediation.effort,
            ", ".join(f.compliance_controls),
            f.well_arch_pillar,
            f.first_seen[:10] if f.first_seen else "",
            f.last_seen[:10]  if f.last_seen  else "",
            "Yes" if f.suppressed else "No",
            f.remediation.cli,
            f.remediation.console,
        ]

        for col_idx, val in enumerate(data, start=1):
            cell = ws.cell(row=row_idx, column=col_idx, value=val)
            cell.font      = CELL_FONT
            cell.alignment = WRAP_ALIGN

            # Severity color on severity column (col 3)
            if col_idx == 3:
                sev = f.severity.value
                cell.fill = SEV_FILL.get(sev, SUBHEADER_FILL)
                cell.font = Font(bold=True, color="FF050912", size=9)

            # Green on negative cost (savings)
            if col_idx == 13 and isinstance(val, float) and val < 0:
                cell.font = SAVINGS_FONT

        ws.row_dimensions[row_idx].height = 30

    # Freeze header row
    ws.freeze_panes = "A2"

    # Set reasonable column widths
    col_widths = [16,10,10,12,14,18,14,12,18,20,45,50,22,10,30,18,12,12,10,50,40]
    for i, width in enumerate(col_widths, start=1):
        ws.column_dimensions[get_column_letter(i)].width = min(width, 60)

    # Auto-filter
    ws.auto_filter.ref = f"A1:{get_column_letter(len(COLS))}1"


def _write_account_tab(wb, result: OrgScanResult) -> None:
    ws = wb.create_sheet("By Account")

    COLS = ["Account Name", "Account ID", "Status", "Risk Score",
            "CRITICAL", "HIGH", "MEDIUM", "LOW", "Total Findings",
            "Monthly Savings ($)", "Annual Savings ($)"]

    _write_header_row(ws, 1, COLS)

    accounts_sorted = sorted(result.account_results, key=lambda a: -a.risk_score)

    for row_idx, ar in enumerate(accounts_sorted, start=2):
        by_sev = {s.value: 0 for s in Severity}
        for f in ar.findings:
            if not f.suppressed:
                by_sev[f.severity.value] = by_sev.get(f.severity.value, 0) + 1

        data = [
            ar.account_name, ar.account_id, ar.status, ar.risk_score,
            by_sev.get("CRITICAL", 0), by_sev.get("HIGH", 0),
            by_sev.get("MEDIUM", 0), by_sev.get("LOW", 0),
            sum(by_sev.values()),
            round(ar.monthly_savings, 2),
            round(ar.monthly_savings * 12, 2),
        ]

        for col_idx, val in enumerate(data, start=1):
            cell = ws.cell(row=row_idx, column=col_idx, value=val)
            cell.font      = CELL_FONT
            cell.alignment = WRAP_ALIGN
            if col_idx in (10, 11) and isinstance(val, float) and val > 0:
                cell.font = SAVINGS_FONT

    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(COLS))}1"
    for i, w in enumerate([22,14,12,12,10,8,10,8,14,20,20], start=1):
        ws.column_dimensions[get_column_letter(i)].width = w
