"""Report & Checklist Exporters for Enterprise Migration Planner."""

from __future__ import annotations

import csv
import html
import json
from dataclasses import asdict
from pathlib import Path
from typing import Dict, List

from collectors.orchestrator import TenantDiscoveryBundle
from core.permission_lifecycle import PermissionRevocationReceipt
from planner.checklist_mapper import ChecklistRow
from planner.eta_engine import TenantMigrationPlanSummary, format_duration_dhms
from planner.risk_advisor import ArchitectureFinding


# Section-specific column headers matching the customer's exact CSV template
SECTION_HEADERS: Dict[str, List[str]] = {
    "Primary Contacts for Deployment": [
        "Primary Contacts for Deployment",
        "Contact 1 (email/phone)",
        "Contact 2 (email/phone)",
        "Contact 3 (email/phone)",
    ],
    "Users": ["Users", "Details", "", ""],
    "Existing Environment Summary": ["Existing Environment Summary", "", "", ""],
    "Calendar Environment": ["Calendar Environment", "", "Details", ""],
    "Software & Hardware Support": [
        "Software & Hardware Support",
        "Supported Items",
        "Details",
        "",
    ],
}


class ReportExporter:
    """Exports discovery & migration plan outputs to Customer CSV, Consultant CSV, Multi-Tab Excel XML, and HTML."""

    @staticmethod
    def export_customer_template_csv(
        rows: List[ChecklistRow],
        output_path: str | Path,
        include_broadened: bool = True,
    ) -> Path:
        """Export the exact 4-column Customer Deployment Checklist CSV format."""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        with path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            current_section = None

            for r in rows:
                if r.is_broadened and not include_broadened:
                    continue
                if r.section != current_section:
                    writer.writerow(["", "", "", ""])
                    header = SECTION_HEADERS.get(
                        r.section, [r.section, "Yes/No", "Details", ""]
                    )
                    writer.writerow(header)
                    current_section = r.section

                writer.writerow([r.question, r.col2, r.col3, r.col4])

        return path

    @staticmethod
    def export_consultant_enriched_csv(
        rows: List[ChecklistRow],
        output_path: str | Path,
    ) -> Path:
        """Export the enriched 8-column Consultant Discovery & Architecture Matrix CSV."""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        with path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(
                [
                    "Section",
                    "Question",
                    "Yes/No or Primary Answer",
                    "Detailed Discovery Answer",
                    "Additional Notes",
                    "Discovery Source",
                    "Microsoft Graph / DNS Endpoint",
                    "Google Workspace Architecture Recommendation",
                ]
            )
            for r in rows:
                writer.writerow(
                    [
                        r.section,
                        r.question,
                        r.col2,
                        r.col3,
                        r.col4,
                        r.source,
                        r.endpoint,
                        r.gws_recommendation,
                    ]
                )
        return path

    @staticmethod
    def export_multi_tab_excel_workbook(
        bundle: TenantDiscoveryBundle,
        checklist_rows: List[ChecklistRow],
        plan: TenantMigrationPlanSummary,
        findings: List[ArchitectureFinding],
        output_path: str | Path,
    ) -> Path:
        """Generate a Multi-Tab Microsoft Excel SpreadsheetML Workbook (.xls)."""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        def _cell(val: object, style: str = "sData") -> str:
            escaped = html.escape(str(val if val is not None else ""))
            return f'<Cell ss:StyleID="{style}"><Data ss:Type="String">{escaped}</Data></Cell>'

        # Tab 1: Customer Checklist
        tab1_rows: List[str] = []
        tab1_rows.append(
            "<Row>"
            + _cell("Section", "sHeader")
            + _cell("Question", "sHeader")
            + _cell("Yes/No / Primary", "sHeader")
            + _cell("Discovered Details", "sHeader")
            + _cell("Source", "sHeader")
            + _cell("Graph / DNS Endpoint", "sHeader")
            + _cell("Google Workspace Migration Recommendation", "sHeader")
            + "</Row>"
        )
        for r in checklist_rows:
            tab1_rows.append(
                "<Row>"
                + _cell(r.section, "sSection")
                + _cell(r.question)
                + _cell(r.col2)
                + _cell(r.col3 if r.col3 else r.col2)
                + _cell(r.source)
                + _cell(r.endpoint)
                + _cell(r.gws_recommendation)
                + "</Row>"
            )

        # Tab 2: Migration Waves & ETAs
        tab2_rows: List[str] = []
        tab2_rows.append(
            "<Row>"
            + _cell("Wave #", "sHeader")
            + _cell("Wave Name", "sHeader")
            + _cell("Workload", "sHeader")
            + _cell("Resources / Users", "sHeader")
            + _cell("Total Items / Files", "sHeader")
            + _cell("Total Volume (GB)", "sHeader")
            + _cell("Full Migration ETA", "sHeader")
            + _cell("Pre-Stage ETA (90% Bulk)", "sHeader")
            + _cell("Delta Cutover ETA (10%)", "sHeader")
            + _cell("Sample Members", "sHeader")
            + "</Row>"
        )
        for w in plan.waves:
            tab2_rows.append(
                "<Row>"
                + _cell(w.wave_number)
                + _cell(w.wave_name, "sSection")
                + _cell(w.workload_type)
                + _cell(f"{w.resource_count:,}")
                + _cell(f"{w.total_items:,}")
                + _cell(f"{w.total_gb:,.2f}")
                + _cell(w.full_eta_formatted)
                + _cell(w.prestage_eta_formatted)
                + _cell(w.delta_eta_formatted)
                + _cell(", ".join(w.members_preview[:6]))
                + "</Row>"
            )

        # Tab 3: Architecture & Risk Findings
        tab3_rows: List[str] = []
        tab3_rows.append(
            "<Row>"
            + _cell("Severity", "sHeader")
            + _cell("Category", "sHeader")
            + _cell("Finding Title", "sHeader")
            + _cell("Discovered State", "sHeader")
            + _cell("Google Workspace Architecture Recommendation", "sHeader")
            + "</Row>"
        )
        for f_item in findings:
            tab3_rows.append(
                "<Row>"
                + _cell(f_item.severity, "sSection")
                + _cell(f_item.category)
                + _cell(f_item.title)
                + _cell(f_item.discovered_state)
                + _cell(f_item.recommendation)
                + "</Row>"
            )

        # Tab 4: Mailboxes & Drives Sizing
        tab4_rows: List[str] = []
        tab4_rows.append(
            "<Row>"
            + _cell("Resource Type", "sHeader")
            + _cell("UPN / Site URL", "sHeader")
            + _cell("Display Name", "sHeader")
            + _cell("Department / Template", "sHeader")
            + _cell("Item / File Count", "sHeader")
            + _cell("Storage (GB)", "sHeader")
            + _cell("Flags (Archive / >500k)", "sHeader")
            + "</Row>"
        )
        for m in bundle.exchange.mailboxes[:1000]:
            tab4_rows.append(
                "<Row>"
                + _cell("Exchange Mailbox")
                + _cell(m.user_principal_name)
                + _cell(m.display_name)
                + _cell(m.department)
                + _cell(m.item_count)
                + _cell(f"{m.storage_gb:.3f}")
                + _cell("Has In-Place Archive" if m.has_archive else "")
                + "</Row>"
            )
        for od in bundle.files_teams.onedrive_accounts[:500]:
            tab4_rows.append(
                "<Row>"
                + _cell("OneDrive")
                + _cell(od.resource_id)
                + _cell(od.display_name)
                + _cell("")
                + _cell(od.file_count)
                + _cell(f"{od.storage_gb:.3f}")
                + _cell("LARGE (>500k files)" if od.is_large_resource else "")
                + "</Row>"
            )
        for sp in bundle.files_teams.sharepoint_sites[:500]:
            tab4_rows.append(
                "<Row>"
                + _cell("SharePoint Site")
                + _cell(sp.resource_id)
                + _cell(sp.display_name)
                + _cell(sp.template_or_owner)
                + _cell(sp.file_count)
                + _cell(f"{sp.storage_gb:.3f}")
                + _cell("LARGE (>500k files)" if sp.is_large_resource else "")
                + "</Row>"
            )

        xml_content = f"""<?xml version="1.0" encoding="UTF-8"?>
<?mso-application progid="Excel.Sheet"?>
<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet"
 xmlns:o="urn:schemas-microsoft-com:office:office"
 xmlns:x="urn:schemas-microsoft-com:office:excel"
 xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">
 <Styles>
  <Style ss:ID="Default" ss:Name="Normal">
   <Alignment ss:Vertical="Top" ss:WrapText="1"/>
   <Font ss:FontName="Calibri" ss:Size="11"/>
  </Style>
  <Style ss:ID="sHeader">
   <Alignment ss:Vertical="Center" ss:WrapText="1"/>
   <Font ss:FontName="Calibri" ss:Size="11" ss:Bold="1" ss:Color="#FFFFFF"/>
   <Interior ss:Color="#1E3A8A" ss:Pattern="Solid"/>
  </Style>
  <Style ss:ID="sSection">
   <Alignment ss:Vertical="Top" ss:WrapText="1"/>
   <Font ss:FontName="Calibri" ss:Size="11" ss:Bold="1" ss:Color="#0F172A"/>
   <Interior ss:Color="#E2E8F0" ss:Pattern="Solid"/>
  </Style>
  <Style ss:ID="sData">
   <Alignment ss:Vertical="Top" ss:WrapText="1"/>
   <Font ss:FontName="Calibri" ss:Size="11"/>
  </Style>
 </Styles>
 <Worksheet ss:Name="1_Deployment_Checklist">
  <Table>
   {''.join(tab1_rows)}
  </Table>
 </Worksheet>
 <Worksheet ss:Name="2_Migration_Waves_ETA">
  <Table>
   {''.join(tab2_rows)}
  </Table>
 </Worksheet>
 <Worksheet ss:Name="3_Architecture_Risks">
  <Table>
   {''.join(tab3_rows)}
  </Table>
 </Worksheet>
 <Worksheet ss:Name="4_Sizing_Inventory">
  <Table>
   {''.join(tab4_rows)}
  </Table>
 </Worksheet>
</Workbook>"""

        path.write_text(xml_content, encoding="utf-8")
        return path

    @staticmethod
    def export_executive_html_report(
        bundle: TenantDiscoveryBundle,
        checklist_rows: List[ChecklistRow],
        plan: TenantMigrationPlanSummary,
        findings: List[ArchitectureFinding],
        output_path: str | Path,
    ) -> Path:
        """Export a standalone Executive HTML Report for customer presentation."""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        id_res = bundle.identity
        ex_res = bundle.exchange
        ft_res = bundle.files_teams

        findings_html = ""
        for f_item in findings:
            badge_bg = (
                "#ef4444"
                if f_item.severity == "HIGH"
                else ("#f59e0b" if f_item.severity == "MEDIUM" else "#3b82f6")
            )
            findings_html += f"""
            <tr>
              <td><span style="background:{badge_bg};color:#fff;padding:3px 8px;border-radius:4px;font-weight:600;font-size:12px;">{html.escape(f_item.severity)}</span></td>
              <td><strong>{html.escape(f_item.category)}</strong><br>{html.escape(f_item.title)}</td>
              <td>{html.escape(f_item.discovered_state)}</td>
              <td>{html.escape(f_item.recommendation)}</td>
            </tr>"""

        waves_html = ""
        for w in plan.waves:
            waves_html += f"""
            <tr>
              <td><strong>Wave {w.wave_number}</strong></td>
              <td>{html.escape(w.wave_name)}</td>
              <td>{html.escape(w.workload_type)}</td>
              <td>{w.resource_count:,}</td>
              <td>{w.total_items:,}</td>
              <td>{w.total_gb:,.2f} GB</td>
              <td><strong>{w.full_eta_formatted}</strong></td>
              <td>{w.prestage_eta_formatted}</td>
              <td><span style="color:#059669;font-weight:600;">{w.delta_eta_formatted}</span></td>
            </tr>"""

        checklist_html = ""
        for r in checklist_rows:
            ans = r.col3 if r.col3 else r.col2
            checklist_html += f"""
            <tr>
              <td><strong>{html.escape(r.section)}</strong></td>
              <td>{html.escape(r.question)}</td>
              <td>{html.escape(r.col2 if r.col3 else 'Yes')}</td>
              <td>{html.escape(ans)}</td>
              <td><small style="color:#475569;">{html.escape(r.endpoint)}</small></td>
              <td>{html.escape(r.gws_recommendation)}</td>
            </tr>"""

        doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Enterprise Discovery & Google Workspace Migration Plan — {html.escape(id_res.organization_name or id_res.default_domain)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 32px; }}
    .container {{ max-width: 1360px; margin: 0 auto; }}
    .header {{ background: linear-gradient(135deg, #0f172a, #1e3a8a); color: #fff; padding: 28px 36px; border-radius: 12px; margin-bottom: 24px; }}
    .header h1 {{ margin: 0 0 8px 0; font-size: 26px; }}
    .header p {{ margin: 0; color: #cbd5e1; font-size: 14px; }}
    .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 28px; }}
    .kpi {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 18px 20px; box-shadow: 0 1px 3px rgba(0,0,0,0.04); }}
    .kpi .label {{ font-size: 12px; text-transform: uppercase; color: #64748b; font-weight: 600; }}
    .kpi .val {{ font-size: 24px; font-weight: 700; color: #0f172a; margin-top: 6px; }}
    .kpi .sub {{ font-size: 12px; color: #059669; margin-top: 4px; }}
    h2 {{ font-size: 19px; margin: 28px 0 12px 0; color: #1e293b; border-bottom: 2px solid #e2e8f0; padding-bottom: 8px; }}
    table {{ width: 100%; border-collapse: collapse; background: #fff; border-radius: 8px; overflow: hidden; border: 1px solid #e2e8f0; margin-bottom: 24px; font-size: 13px; }}
    th {{ background: #1e293b; color: #fff; text-align: left; padding: 10px 12px; font-weight: 600; }}
    td {{ padding: 10px 12px; border-top: 1px solid #e2e8f0; vertical-align: top; line-height: 1.45; }}
    tr:nth-child(even) td {{ background: #f8fafc; }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>Google Workspace Automated Discovery & Migration Plan</h1>
      <p>Tenant: <strong>{html.escape(id_res.organization_name or id_res.default_domain)}</strong> ({html.escape(id_res.tenant_id)}) &bull; Collected: {html.escape(bundle.collected_at_iso)} &bull; Graph API Calls: {bundle.api_calls_made}</p>
    </div>

    <div class="kpi-grid">
      <div class="kpi">
        <div class="label">Active Member Users</div>
        <div class="val">{id_res.active_member_users:,}</div>
        <div class="sub">{id_res.total_paid_licenses:,} Paid Licenses &bull; {id_res.guest_users:,} Guests</div>
      </div>
      <div class="kpi">
        <div class="label">Exchange Mailboxes</div>
        <div class="val">{ex_res.total_mailboxes:,}</div>
        <div class="sub">{round(ex_res.total_mailbox_bytes / (1024**3), 1):,.1f} GB &bull; ETA: {format_duration_dhms(plan.exchange_full_seconds)}</div>
      </div>
      <div class="kpi">
        <div class="label">OneDrive Accounts</div>
        <div class="val">{ft_res.total_onedrive_accounts:,}</div>
        <div class="sub">{round(ft_res.total_onedrive_bytes / (1024**3), 1):,.1f} GB &bull; ETA: {format_duration_dhms(plan.onedrive_full_seconds)}</div>
      </div>
      <div class="kpi">
        <div class="label">SharePoint Sites</div>
        <div class="val">{ft_res.total_sharepoint_sites:,}</div>
        <div class="sub">{round(ft_res.total_sharepoint_bytes / (1024**3), 1):,.1f} GB &bull; ETA: {format_duration_dhms(plan.sharepoint_full_seconds)}</div>
      </div>
      <div class="kpi">
        <div class="label">Microsoft Teams</div>
        <div class="val">{ft_res.total_teams:,}</div>
        <div class="sub">{ft_res.total_team_messages:,} Msgs &bull; ETA: {format_duration_dhms(plan.teams_full_seconds)}</div>
      </div>
      <div class="kpi">
        <div class="label">SAML / OIDC Apps</div>
        <div class="val">{len(id_res.saml_apps)} / {len(id_res.oidc_apps)}</div>
        <div class="sub">{id_res.ca_policies_enabled} Active Conditional Access Policies</div>
      </div>
    </div>

    <h2>1. Google Migration Planner Wave Schedule & Water-Filling ETAs</h2>
    <table>
      <thead>
        <tr>
          <th>Wave</th><th>Wave Name</th><th>Workload</th><th>Count</th><th>Items / Files</th><th>Volume</th><th>Full ETA</th><th>Pre-Stage (90%)</th><th>Delta Cutover (10%)</th>
        </tr>
      </thead>
      <tbody>{waves_html}</tbody>
    </table>

    <h2>2. Automated Architecture & Migration Risk Advisor</h2>
    <table>
      <thead>
        <tr>
          <th>Severity</th><th>Category & Title</th><th>Discovered State</th><th>Google Workspace Recommendation</th>
        </tr>
      </thead>
      <tbody>{findings_html}</tbody>
    </table>

    <h2>3. Auto-Populated Customer Deployment Checklist ({len(checklist_rows)} Items)</h2>
    <table>
      <thead>
        <tr>
          <th>Section</th><th>Question</th><th>Yes/No</th><th>Discovered Details</th><th>Source Endpoint</th><th>Google Workspace Action</th>
        </tr>
      </thead>
      <tbody>{checklist_html}</tbody>
    </table>
  </div>
</body>
</html>"""

        path.write_text(doc, encoding="utf-8")
        return path

    @staticmethod
    def export_permission_revocation_proof_json(
        receipt: PermissionRevocationReceipt,
        output_path: str | Path,
    ) -> Path:
        """Export machine-readable JSON audit receipt of permission revocation."""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(asdict(receipt), indent=2), encoding="utf-8")
        return path

    @staticmethod
    def export_permission_revocation_proof_html(
        receipt: PermissionRevocationReceipt,
        output_path: str | Path,
    ) -> Path:
        """Export an auditor-ready HTML/PDF Client Permission Revocation & Security Offboarding Certificate."""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        status_bg = "#059669" if receipt.verified_zero_permissions else "#d97706"
        status_title = (
            "VERIFIED OFFBOARDING: ZERO ACTIVE PERMISSIONS REMAINING"
            if receipt.verified_zero_permissions
            else "PARTIAL / MANUAL REVOCATION REQUIRED IN ENTRA PORTAL"
        )

        actions_rows = ""
        if receipt.revocation_actions:
            for act in receipt.revocation_actions:
                badge_color = "#059669" if act.succeeded else "#ef4444"
                actions_rows += f"""
                <tr>
                  <td><strong>{html.escape(act.action_type)}</strong></td>
                  <td><code>{html.escape(act.target_id)}</code></td>
                  <td>{html.escape(act.consent_type)}</td>
                  <td><code>{html.escape(act.scopes_or_role)}</code></td>
                  <td><code>{html.escape(act.endpoint)}</code></td>
                  <td><span style="background:{badge_color};color:#fff;padding:2px 8px;border-radius:4px;font-weight:600;font-size:12px;">HTTP {act.http_status}</span></td>
                  <td><code>{html.escape(act.graph_request_id)}</code></td>
                  <td>{html.escape(act.timestamp_iso)}</td>
                </tr>"""
        else:
            actions_rows = """
            <tr>
              <td colspan="8" style="text-align:center;color:#059669;font-weight:600;">
                No active OAuth2 permission grants or App Role assignments were present on this Service Principal at the time of inspection (0 active grants).
              </td>
            </tr>"""

        remaining_rows = ""
        if receipt.grants_remaining_after or receipt.app_roles_remaining_after:
            for g in receipt.grants_remaining_after:
                remaining_rows += f"""
                <tr>
                  <td>Delegated OAuth2 Grant</td>
                  <td><code>{html.escape(str(g.get('id', '')))}</code></td>
                  <td>{html.escape(str(g.get('consentType', '')))}</td>
                  <td><code>{html.escape(str(g.get('scope', '')))}</code></td>
                </tr>"""
            for r in receipt.app_roles_remaining_after:
                remaining_rows += f"""
                <tr>
                  <td>App Role Assignment</td>
                  <td><code>{html.escape(str(r.get('id', '')))}</code></td>
                  <td>App-Only</td>
                  <td><code>{html.escape(str(r.get('appRoleId', '')))}</code></td>
                </tr>"""
        else:
            remaining_rows = """
            <tr>
              <td colspan="4" style="text-align:center;color:#059669;font-weight:700;padding:16px;">
                ✓ 0 Active Delegated OAuth2 Permission Grants &bull; ✓ 0 Active Application Role Assignments
              </td>
            </tr>"""

        shared_cli_note = ""
        if receipt.is_shared_microsoft_cli:
            shared_cli_note = f"""
            <div style="background:#eff6ff;border-left:4px solid #2563eb;padding:12px 16px;border-radius:6px;margin-bottom:20px;font-size:13px;color:#1e3a8a;">
              <strong>Note on Microsoft Entra Portal Visibility:</strong> Discovery authenticated via Microsoft's official
              first-party Public Client ID (<code>{html.escape(receipt.client_id)}</code> — <strong>{html.escape(receipt.app_display_name)}</strong>).
              In the Microsoft Entra Admin Center under <em>Identity &rarr; Applications &rarr; Enterprise applications</em>,
              Microsoft's default filter (<code>Application type == Enterprise Applications</code>) hides first-party CLI service principals
              unless you change the filter to <strong>All applications</strong> and search for <code>{html.escape(receipt.client_id)}</code>,
              or click the direct deep-links in Section 4 below.
            </div>"""

        doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Client Permission Revocation & Security Offboarding Certificate — {html.escape(receipt.organization_name or receipt.tenant_id)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 32px; }}
    .container {{ max-width: 1180px; margin: 0 auto; background: #fff; border: 1px solid #cbd5e1; border-radius: 12px; padding: 36px 44px; box-shadow: 0 10px 25px -5px rgba(0,0,0,0.05); }}
    .top-bar {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #e2e8f0; padding-bottom: 20px; margin-bottom: 22px; }}
    .top-bar h1 {{ margin: 0 0 6px 0; font-size: 24px; color: #0f172a; }}
    .top-bar p {{ margin: 0; color: #475569; font-size: 13px; }}
    .print-btn {{ background: #1e293b; color: #fff; border: none; padding: 10px 18px; border-radius: 6px; font-weight: 600; cursor: pointer; font-size: 13px; }}
    .status-banner {{ background: {status_bg}; color: #fff; padding: 18px 24px; border-radius: 8px; margin-bottom: 24px; }}
    .status-banner h2 {{ margin: 0 0 6px 0; font-size: 18px; letter-spacing: 0.3px; }}
    .status-banner p {{ margin: 0; font-size: 13.5px; opacity: 0.95; }}
    h3 {{ font-size: 16px; color: #1e293b; margin: 26px 0 10px 0; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }}
    table {{ width: 100%; border-collapse: collapse; margin-bottom: 18px; font-size: 13px; border: 1px solid #e2e8f0; }}
    th {{ background: #f1f5f9; color: #334155; text-align: left; padding: 9px 12px; font-weight: 600; border-bottom: 1px solid #cbd5e1; }}
    td {{ padding: 9px 12px; border-bottom: 1px solid #e2e8f0; vertical-align: top; line-height: 1.45; }}
    code {{ background: #f1f5f9; padding: 2px 5px; border-radius: 4px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: #0f172a; }}
    pre {{ background: #0f172a; color: #f8fafc; padding: 16px; border-radius: 8px; overflow-x: auto; font-size: 12.5px; line-height: 1.5; }}
    .link-box {{ display: flex; gap: 12px; flex-wrap: wrap; margin: 12px 0; }}
    .btn-link {{ display: inline-block; background: #2563eb; color: #fff; text-decoration: none; padding: 9px 16px; border-radius: 6px; font-size: 13px; font-weight: 600; }}
    .btn-link.secondary {{ background: #0f766e; }}
    .btn-link.dark {{ background: #334155; }}
    @media print {{
      body {{ background: #fff; padding: 0; }}
      .container {{ border: none; box-shadow: none; padding: 10px; }}
      .print-btn {{ display: none; }}
    }}
  </style>
</head>
<body>
  <div class="container">
    <div class="top-bar">
      <div>
        <h1>Microsoft Entra ID Permission Revocation & Offboarding Certificate</h1>
        <p>Automated Discovery & Google Workspace Migration Assessment — Client Security Attestation</p>
      </div>
      <button class="print-btn" onclick="window.print()">🖨 Print / Save as PDF</button>
    </div>

    <div class="status-banner">
      <h2>{html.escape(status_title)}</h2>
      <p>{html.escape(receipt.verification_note)}</p>
    </div>

    {shared_cli_note}

    <h3>1. Customer Tenant & Enterprise Application Identity</h3>
    <table>
      <tbody>
        <tr>
          <th style="width:28%">Organization Name & Domain</th>
          <td><strong>{html.escape(receipt.organization_name or 'N/A')}</strong> ({html.escape(receipt.default_domain or 'N/A')})</td>
        </tr>
        <tr>
          <th>Microsoft Entra Tenant ID</th>
          <td><code>{html.escape(receipt.tenant_id)}</code></td>
        </tr>
        <tr>
          <th>Enterprise Application Display Name</th>
          <td><strong>{html.escape(receipt.app_display_name)}</strong></td>
        </tr>
        <tr>
          <th>Application (Client) ID</th>
          <td><code>{html.escape(receipt.client_id)}</code></td>
        </tr>
        <tr>
          <th>Tenant Service Principal Object ID</th>
          <td><code>{html.escape(receipt.sp_object_id or 'Not Present / Deleted')}</code></td>
        </tr>
        <tr>
          <th>Revocation Executed By (Admin UPN)</th>
          <td><code>{html.escape(receipt.admin_upn)}</code> at <strong>{html.escape(receipt.revoked_at_iso)}</strong></td>
        </tr>
        <tr>
          <th>Service Principal Deletion Status</th>
          <td>{'✓ Enterprise Application Service Principal Deleted from Tenant' if receipt.service_principal_deleted else 'Service Principal Retained — Delegated OAuth2 Grants Revoked'}</td>
        </tr>
        <tr>
          <th>Local OAuth Token Cache Destruction</th>
          <td>{'✓ Verified Deleted (~/.enterprise_migration_planner_session.json removed & memory cleared)' if receipt.local_cache_cleared else 'In-Memory Only'}</td>
        </tr>
      </tbody>
    </table>

    <h3>2. Itemized Microsoft Graph API Permission Revocation Audit Log</h3>
    <p style="font-size:13px;color:#475569;margin-top:0;">
      Each <code>Graph Request ID</code> below is the official Microsoft Entra Correlation ID recorded in your tenant's
      <strong>Microsoft Entra Audit Logs</strong> (<em>Monitoring &amp; health &rarr; Audit logs</em>).
    </p>
    <table>
      <thead>
        <tr>
          <th>Action</th>
          <th>Grant / Object ID</th>
          <th>Consent Type</th>
          <th>Revoked Scopes / Role</th>
          <th>Graph API Endpoint</th>
          <th>Result</th>
          <th>Graph Request ID (Audit Correlation ID)</th>
          <th>Timestamp (UTC)</th>
        </tr>
      </thead>
      <tbody>{actions_rows}</tbody>
    </table>

    <h3>3. Post-Revocation Live Verification Query Result</h3>
    <table>
      <thead>
        <tr>
          <th>Permission Type</th>
          <th>Grant / Assignment ID</th>
          <th>Consent Scope</th>
          <th>Remaining Permissions</th>
        </tr>
      </thead>
      <tbody>{remaining_rows}</tbody>
    </table>

    <h3>4. Independent Client Verification Guide (For Customer CISO / Entra Admin)</h3>
    <p style="font-size:13px;color:#334155;">
      Your security team can independently verify that zero permissions remain using any of the three methods below:
    </p>
    <div class="link-box">
      <a class="btn-link" href="{html.escape(receipt.entra_permissions_blade_url)}" target="_blank" rel="noopener">
        1. Open Enterprise App Permissions Blade in Entra Portal &rarr;
      </a>
      <a class="btn-link secondary" href="{html.escape(receipt.entra_properties_blade_url)}" target="_blank" rel="noopener">
        2. Open Enterprise App Properties Blade (To Delete SP) &rarr;
      </a>
      <a class="btn-link dark" href="{html.escape(receipt.entra_audit_logs_url)}" target="_blank" rel="noopener">
        3. View Microsoft Entra Audit Logs &rarr;
      </a>
    </div>

    <p style="font-size:13px;color:#334155;margin-top:16px;margin-bottom:6px;">
      <strong>PowerShell Self-Verification One-Liner (Run in Azure Cloud Shell or Local PowerShell):</strong>
    </p>
    <pre>{html.escape(receipt.verification_powershell_script)}</pre>
  </div>
</body>
</html>"""

        path.write_text(doc, encoding="utf-8")
        return path


