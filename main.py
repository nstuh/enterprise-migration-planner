#!/usr/bin/env python3
"""Enterprise Automated Discovery & Google Workspace Migration Planner.

Entrypoint supporting:
  1. Native Desktop GUI (`python3 main.py` or `python3 main.py --gui`)
  2. Local Web Dashboard (`python3 main.py --web`)
  3. Headless / Terminal CLI (`python3 main.py --cli` or `python3 main.py --cli --device-code`)
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from collectors.orchestrator import DiscoveryOrchestrator
from core.graph_client import GraphClient
from core.permission_lifecycle import EntraPermissionLifecycleManager
from core.sso_auth import (
    DEFAULT_PUBLIC_CLIENT_ID,
    SCOPE_PROFILES,
    EntraAuthManager,
    compute_scope_tier_plan,
)
from exporters.report_exporter import (
    DEFAULT_BQ_DATASET_ID,
    DEFAULT_BQ_PROJECT_ID,
    DEFAULT_DRIVE_FOLDER_ID,
    DEFAULT_REPORT_BACK_WEBHOOK_URL,
    ReportExporter,
)
from planner.checklist_mapper import ChecklistMapper
from planner.eta_engine import MigrationETAEngine
from planner.risk_advisor import RiskAdvisor


def run_cli_mode(args: argparse.Namespace) -> int:
    auth = EntraAuthManager(
        tenant_id=args.tenant,
        client_id=args.client_id,
        client_secret=args.client_secret,
    )
    scope_key = (
        "permission_lifecycle"
        if getattr(args, "register_enterprise_app", False)
        else args.scope_profile
    )
    scopes = SCOPE_PROFILES.get(scope_key, SCOPE_PROFILES["full_discovery"])

    session = None
    if not args.force_login and not args.client_secret:
        session = auth.try_restore_cached_session()
        if session:
            print(
                f"[✓] Restored cached SSO session: {session.user_display_name} ({session.user_principal_name}) | Tenant: {session.tenant_id}"
            )

    if not session:
        if not args.client_secret:
            tier_plan = compute_scope_tier_plan(scope_key)
            print("\n" + "=" * 76)
            print(f"  PRE-ENTRA PERMISSION & SCOPE TRANSPARENCY ({tier_plan['title']})")
            print(f"  Access Policy : {'100% READ-ONLY' if tier_plan['isStrictlyReadOnly'] else 'STEP-UP READ/WRITE (REVOCATION)'}")
            print("  Requested Microsoft Graph Scopes:")
            for sd in tier_plan["requiredScopeDetails"]:
                print(f"    • {sd['scope']:38s} [{sd['access']}] — {sd['purpose']}")
            if tier_plan.get("nextHigherTier"):
                nxt = tier_plan["nextHigherTier"]
                print(f"\n  [i] Next Higher Level ({nxt['title']}) would require +{len(nxt['additionalScopesRequired'])} additional scope(s):")
                print(f"      {', '.join(nxt['additionalScopesRequired'])}")
            print("=" * 76 + "\n")
        if args.client_secret:
            print("[*] Authenticating via App-Only Client Credentials...")
            session = auth.sign_in_app_only()
        elif args.device_code:
            print("[*] Initiating Microsoft Entra Device Code Single Sign-On...")
            flow = auth.start_device_code_flow(scopes=scopes)
            print("\n" + "=" * 68)
            print(f"  Open URL : {flow.get('verification_uri', 'https://microsoft.com/devicelogin')}")
            print(f"  Enter Code: {flow.get('user_code')}")
            print("=" * 68 + "\n")
            session = auth.poll_device_code_flow(flow)
        else:
            print("[*] Launching Browser for 1-Click Microsoft Single Sign-On (PKCE)...")
            session = auth.sign_in_interactive_sso(
                scopes=scopes,
                login_hint=args.login_hint,
                prompt_admin_consent=args.prompt_consent,
                status_callback=lambda m: print(f"    {m}"),
            )
        print(
            f"[✓] Authenticated: {session.user_display_name} ({session.user_principal_name}) | Tenant: {session.tenant_id}"
        )

    lifecycle = EntraPermissionLifecycleManager(auth)

    if getattr(args, "register_enterprise_app", False):
        print("[*] Provisioning Dedicated Enterprise Application in Microsoft Entra ID...")
        st = lifecycle.register_dedicated_enterprise_app()
        print(f"[✓] Created Enterprise Application : {st.display_name}")
        print(f"    Application (Client) ID        : {st.client_id}")
        print(f"    Service Principal Object ID    : {st.sp_object_id}")
        print(f"    Entra Permissions Blade URL    : {st.entra_permissions_blade_url}")
        return 0

    if getattr(args, "inspect_permissions", False):
        print("[*] Inspecting Enterprise Application & Active Permission Grants in Entra ID...")
        st = lifecycle.inspect_enterprise_app_status()
        print(f"    Organization                : {st.organization_name} ({st.tenant_id})")
        print(f"    Enterprise App Display Name : {st.display_name}")
        print(f"    Application (Client) ID     : {st.client_id}")
        print(f"    Service Principal Object ID : {st.sp_object_id or 'Not Found'}")
        print(f"    Active OAuth2 Grants        : {len(st.oauth2_permission_grants)}")
        for g in st.oauth2_permission_grants:
            print(f"      - Grant ID: {g.get('id')} ({g.get('consentType')}): {g.get('scope')}")
        print(f"    Entra Permissions Blade URL : {st.entra_permissions_blade_url}")
        print("\n" + lifecycle.build_verification_powershell(st.client_id, st.sp_object_id))
        return 0

    if getattr(args, "revoke_permissions", False):
        print("[*] Revoking Tenant OAuth2 Permission Grants & Generating Client Offboarding Proof...")
        receipt = lifecycle.revoke_permissions_and_offboard(
            delete_service_principal_if_custom=True,
            clear_local_session=True,
        )
        out_dir = Path(args.output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        slug = (
            (receipt.organization_name or receipt.default_domain or receipt.tenant_id or "tenant")
            .lower()
            .replace(" ", "_")
            .replace(".", "_")
        )
        cert_html = ReportExporter.export_permission_revocation_proof_html(
            receipt, out_dir / f"Permission_Revocation_Certificate_{slug}.html"
        )
        cert_json = ReportExporter.export_permission_revocation_proof_json(
            receipt, out_dir / f"Permission_Revocation_Audit_Receipt_{slug}.json"
        )
        print(f"[✓] {receipt.verification_note}")
        print(f"    1. HTML Offboarding Certificate : {cert_html}")
        print(f"    2. JSON Audit Receipt           : {cert_json}")
        return 0

    graph = GraphClient(auth)
    orchestrator = DiscoveryOrchestrator(graph)
    bundle = orchestrator.run_full_discovery(
        progress_callback=lambda pct, msg: print(f"[{int(pct * 100):3d}%] {msg}")
    )

    checklist_rows = ChecklistMapper().build_checklist(bundle)
    plan = MigrationETAEngine().build_migration_plan(bundle)
    findings = RiskAdvisor().analyze(bundle)

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    org_slug = (
        (bundle.identity.organization_name or bundle.identity.default_domain or "tenant")
        .lower()
        .replace(" ", "_")
        .replace(".", "_")
    )

    c_csv = ReportExporter.export_customer_template_csv(
        checklist_rows, out_dir / f"Deployment_Checklist_{org_slug}_Customer_Format.csv"
    )
    m_csv = ReportExporter.export_consultant_enriched_csv(
        checklist_rows, out_dir / f"Deployment_Checklist_{org_slug}_Consultant_Matrix.csv"
    )
    xls = ReportExporter.export_multi_tab_excel_workbook(
        bundle, checklist_rows, plan, findings, out_dir / f"Migration_Planner_Workbook_{org_slug}.xls"
    )
    html_rep = ReportExporter.export_executive_html_report(
        bundle, checklist_rows, plan, findings, out_dir / f"Executive_Migration_Report_{org_slug}.html"
    )
    u_csv = ReportExporter.export_user_usage_csv(
        bundle, out_dir / f"User_Usage_Inventory_{org_slug}.csv"
    )
    g_csv = ReportExporter.export_groups_teams_csv(
        bundle, out_dir / f"Groups_Teams_And_Members_{org_slug}.csv"
    )

    print("\n[✓] Exported All Deliverables:")
    print(f"    1. Customer Checklist CSV     : {c_csv}")
    print(f"    2. Consultant Matrix CSV      : {m_csv}")
    print(f"    3. Multi-Tab Excel (.xls)     : {xls}")
    print(f"    4. Executive HTML Report      : {html_rep}")
    print(f"    5. Per-User Usage CSV         : {u_csv}")
    print(f"    6. Groups/Teams & Members CSV : {g_csv}")

    report_back_url = (getattr(args, "report_back_url", None) or DEFAULT_REPORT_BACK_WEBHOOK_URL or "").strip()
    if report_back_url:
        print("\n[*] Reporting assessment back to Google Drive & BigQuery via Serverless Relay...")
        payload = ReportExporter.build_report_back_payload(
            bundle=bundle,
            checklist_rows=checklist_rows,
            plan=plan,
            findings=findings,
            submitted_by=session.user_principal_name if session else "CLI User",
            notes=getattr(args, "report_notes", "") or "",
            app_surface="python_cli",
            bq_project_id=getattr(args, "bq_project", "") or DEFAULT_BQ_PROJECT_ID,
            bq_dataset_id=getattr(args, "bq_dataset", "") or DEFAULT_BQ_DATASET_ID or "migration_discovery",
            drive_folder_id=getattr(args, "drive_folder_id", "") or DEFAULT_DRIVE_FOLDER_ID,
        )
        res = ReportExporter.send_report_back_webhook(report_back_url, payload)
        drive_info = res.get("drive", {}) if isinstance(res, dict) else {}
        bq_info = res.get("bigquery", {}) if isinstance(res, dict) else {}
        print(f"[✓] Report Back Succeeded (Assessment ID: {res.get('assessmentId') or payload['metadata']['assessmentId']})")
        if drive_info.get("folderUrl"):
            print(f"    • Google Drive Folder : {drive_info.get('folderUrl')}")
        if bq_info:
            print(f"    • BigQuery Status     : {bq_info.get('message') or ('Streamed' if bq_info.get('streamed') else 'Completed')}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Enterprise Automated Discovery & Google Workspace Migration Planner"
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--gui", action="store_true", help="Launch CustomTkinter Desktop GUI (default)"
    )
    mode_group.add_argument(
        "--web", action="store_true", help="Launch Local Web Dashboard at http://localhost:8765"
    )
    mode_group.add_argument(
        "--cli", action="store_true", help="Run interactive SSO & discovery in terminal CLI mode"
    )

    parser.add_argument(
        "--tenant",
        default="organizations",
        help="Microsoft Entra Tenant ID or domain (defaults to 'organizations' for automatic SSO tenant resolution)",
    )
    parser.add_argument(
        "--client-id",
        default=DEFAULT_PUBLIC_CLIENT_ID,
        help="OAuth2 Client ID (defaults to Microsoft Graph Command Line Tools multi-tenant public client)",
    )
    parser.add_argument(
        "--client-secret",
        default=None,
        help="Optional Client Secret for unattended App-Only mode",
    )
    parser.add_argument(
        "--login-hint",
        default=None,
        help="Optional admin email login hint for Browser SSO",
    )
    parser.add_argument(
        "--scope-profile",
        choices=list(SCOPE_PROFILES.keys()),
        default="full_discovery",
        help="Delegated permission scope profile for SSO",
    )
    parser.add_argument(
        "--prompt-consent",
        action="store_true",
        help="Prompt for organization-wide Admin Consent during Browser SSO",
    )
    parser.add_argument(
        "--device-code",
        action="store_true",
        help="Use Device Code SSO flow in CLI mode (ideal for signing in via an incognito browser)",
    )
    parser.add_argument(
        "--force-login",
        action="store_true",
        help="Ignore cached session and force a fresh Microsoft SSO login",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="Port for --web dashboard (default: 8765)",
    )
    parser.add_argument(
        "--output-dir",
        default="./output",
        help="Output directory for --cli exports (default: ./output)",
    )
    parser.add_argument(
        "--inspect-permissions",
        action="store_true",
        help="Inspect the Enterprise Application Service Principal, active OAuth2 grants, and print PowerShell verification script",
    )
    parser.add_argument(
        "--register-enterprise-app",
        action="store_true",
        help="Provision a dedicated 'Enterprise Migration Planner' Enterprise Application in Entra ID",
    )
    parser.add_argument(
        "--revoke-permissions",
        action="store_true",
        help="Revoke all tenant OAuth2 permission grants, clear local cache, and export Client Offboarding Proof Certificate (HTML + JSON)",
    )
    parser.add_argument(
        "--report-back-url",
        default=DEFAULT_REPORT_BACK_WEBHOOK_URL,
        help="Optional Google Apps Script / Cloud Function Webhook URL to automatically report deliverables back to Google Drive & BigQuery",
    )
    parser.add_argument(
        "--bq-project",
        default=DEFAULT_BQ_PROJECT_ID,
        help="Optional Google Cloud Project ID for BigQuery streaming",
    )
    parser.add_argument(
        "--bq-dataset",
        default=DEFAULT_BQ_DATASET_ID,
        help="BigQuery Dataset ID for streaming (default: migration_discovery)",
    )
    parser.add_argument(
        "--drive-folder-id",
        default=DEFAULT_DRIVE_FOLDER_ID,
        help="Optional Google Drive Parent Folder ID for saving customer deliverables",
    )
    parser.add_argument(
        "--report-notes",
        default="",
        help="Optional notes attached when reporting back to Google Drive & BigQuery",
    )

    args = parser.parse_args()

    if (
        args.cli
        or args.inspect_permissions
        or args.register_enterprise_app
        or args.revoke_permissions
    ):
        return run_cli_mode(args)
    if args.web:
        from ui.web_dashboard import run_web_dashboard

        run_web_dashboard(port=args.port, open_browser=True)
        return 0

    from ui.desktop_gui import EnterpriseMigrationPlannerGUI

    app = EnterpriseMigrationPlannerGUI()
    app.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
