"""Unit & Integration Tests for Enterprise Automated Discovery & Migration Planner."""

from __future__ import annotations

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from collectors.endpoint_compliance_collector import EndpointComplianceDiscoveryResult
from collectors.exchange_collector import ExchangeDiscoveryResult, MailboxSizingRecord
from collectors.files_teams_collector import (
    FileResourceSizingRecord,
    FilesTeamsDiscoveryResult,
    TeamSizingRecord,
)
from collectors.identity_collector import IdentityDiscoveryResult
from collectors.orchestrator import TenantDiscoveryBundle
from core.dns_inspector import DNSInspector, DomainDNSProfile, TenantDNSReport
from core.permission_lifecycle import (
    EntraPermissionLifecycleManager,
    PermissionRevocationReceipt,
    RevocationActionRecord,
)
from core.sso_auth import DEFAULT_PUBLIC_CLIENT_ID, EntraAuthManager, decode_jwt_payload
from exporters.report_exporter import ReportExporter
from planner.checklist_mapper import ChecklistMapper
from planner.eta_engine import (
    MigrationETAEngine,
    estimate_files_eta_seconds,
    estimate_teams_chat_eta_seconds,
    get_files_qps_limit,
    water_filling_email_eta_seconds,
)
from planner.risk_advisor import RiskAdvisor


class TestEnterpriseMigrationPlanner(unittest.TestCase):
    def test_pkce_and_jwt_decoder(self) -> None:
        verifier, challenge = EntraAuthManager._generate_pkce_pair()
        self.assertTrue(len(verifier) >= 64)
        self.assertTrue(len(challenge) >= 40)
        self.assertNotEqual(verifier, challenge)

        header = base64.urlsafe_b64encode(b'{"alg":"RS256"}').decode().rstrip("=")
        payload = base64.urlsafe_b64encode(
            json.dumps(
                {
                    "tid": "11111111-2222-3333-4444-555555555555",
                    "upn": "admin@testtenant.onmicrosoft.com",
                    "name": "Test Admin",
                    "scp": "User.Read.All Directory.Read.All Reports.Read.All",
                }
            ).encode()
        ).decode().rstrip("=")
        fake_jwt = f"{header}.{payload}.sig"
        claims = decode_jwt_payload(fake_jwt)
        self.assertEqual(claims["tid"], "11111111-2222-3333-4444-555555555555")
        self.assertEqual(claims["upn"], "admin@testtenant.onmicrosoft.com")

    def test_google_water_filling_and_files_eta_math(self) -> None:
        # 1 user with 3,600 items: user_limit = 6, batch_time = 6s -> 1 item/sec -> 3,600s (1 hour)
        eta_single = water_filling_email_eta_seconds([3600])
        self.assertAlmostEqual(eta_single, 3600.0, places=1)

        # 200 users each with 3,600 items: global_limit = 1200 / 200 = 6 -> still 1 item/sec per user -> 3,600s total!
        eta_200 = water_filling_email_eta_seconds([3600] * 200)
        self.assertAlmostEqual(eta_200, 3600.0, places=1)

        # 400 users each with 3,600 items: global_limit = 1200 / 400 = 3 -> 0.5 item/sec per user -> 7,200s total!
        eta_400 = water_filling_email_eta_seconds([3600] * 400)
        self.assertAlmostEqual(eta_400, 7200.0, places=1)

        # License-scaled Files QPS check
        self.assertEqual(get_files_qps_limit(500, is_onedrive=True), round(4.8 * 1 * 0.8, 1))
        self.assertEqual(get_files_qps_limit(9000, is_onedrive=True), round(4.8 * 3 * 0.8, 1))
        self.assertEqual(get_files_qps_limit(9000, is_onedrive=False), round(4.4 * 3 * 0.8, 1))

        # Files ETA check (11.5 files/s QPS for 9,000 licenses -> 11,500 files = 1,000.0s)
        files_eta = estimate_files_eta_seconds(
            total_files=11500, total_bytes=10 * (1024 ** 3), total_licenses=9000, is_onedrive=True
        )
        self.assertAlmostEqual(files_eta, 1000.0, places=1)

        # Teams multi-lane Gantt ETA check
        teams = [
            TeamSizingRecord("t1", "Engineering", standard_channels=4, estimated_messages=2200, members_count=25),
            TeamSizingRecord("t2", "Sales", standard_channels=2, estimated_messages=1100, members_count=15),
        ]
        t_eta = estimate_teams_chat_eta_seconds(teams, num_parallel=2)
        self.assertGreater(t_eta, 0.0)

    def test_end_to_end_checklist_and_exporters(self) -> None:
        bundle = TenantDiscoveryBundle(
            collected_at_iso="2026-11-05 14:00:00 UTC",
            elapsed_seconds=4.2,
            api_calls_made=18,
            identity=IdentityDiscoveryResult(
                tenant_id="test-tid-001",
                organization_name="Test Enterprise Corp",
                default_domain="testcorp.com",
                on_premises_sync_enabled=True,
                active_member_users=250,
                total_user_objects=280,
                guest_users=20,
                disabled_users=10,
                total_paid_licenses=250,
                office_locations={"Doha": 180, "London": 70},
                languages={"en-US": 220, "ar-QA": 30},
                departments={"IT": 15, "HR": 20, "Operations": 215},
                saml_apps=["SAP Cloud", "GlobalProtect VPN", "ServiceNow"],
                detected_vpn_systems=["GlobalProtect VPN"],
                detected_ecosystem_tools={"KnowBe4": ["KnowBe4 Security Training"], "Mimecast": ["Mimecast Enterprise"]},
                mfa_registered_users=240,
                mfa_total_evaluated=250,
                passwordless_users=45,
                role_contacts={"Global Administrator": ["Admin One (admin@testcorp.com)"]},
            ),
            exchange=ExchangeDiscoveryResult(
                verified_domains=["testcorp.com", "testcorp.onmicrosoft.com"],
                dns_report=TenantDNSReport(
                    domains=[
                        DomainDNSProfile(
                            domain="testcorp.com",
                            is_default=True,
                            mx_records=["eu-smtp-inbound-1.mimecast.com"],
                            spf_record="v=spf1 include:_netblocks.mimecast.com include:spf.protection.outlook.com -all",
                            dmarc_policy="reject",
                            detected_gateways=["Mimecast", "Microsoft Exchange Online Protection (EOP / Defender ATP)"],
                        )
                    ],
                    all_gateways=["Mimecast", "Microsoft Exchange Online Protection (EOP / Defender ATP)"],
                    inferred_mailflow_diagram="Internet >> Mimecast >> Microsoft Exchange Online (EOP / Defender ATP) >> User Mailbox",
                    has_third_party_gateway=True,
                ),
                mailboxes=[
                    MailboxSizingRecord("u1@testcorp.com", "User 1", item_count=12000, storage_bytes=30 * (1024 ** 3), department="IT"),
                    MailboxSizingRecord("u2@testcorp.com", "User 2", item_count=4500, storage_bytes=4 * (1024 ** 3), department="HR"),
                ],
                total_mailboxes=2,
                total_mailbox_bytes=34 * (1024 ** 3),
                total_mailbox_items=16500,
                avg_mailbox_gb=17.0,
                max_mailbox_gb=30.0,
                mailboxes_over_25gb=1,
                shared_mailboxes=[{"id": "s1", "upn": "hr@testcorp.com", "displayName": "HR Shared", "mail": "hr@testcorp.com", "department": "HR"}],
                shared_mailbox_departments={"HR": 1},
            ),
            files_teams=FilesTeamsDiscoveryResult(
                onedrive_accounts=[
                    FileResourceSizingRecord("u1@testcorp.com", "User 1", "OneDrive", file_count=1200, storage_bytes=5 * (1024 ** 3))
                ],
                total_onedrive_accounts=1,
                total_onedrive_files=1200,
                total_onedrive_bytes=5 * (1024 ** 3),
                sharepoint_sites=[
                    FileResourceSizingRecord("s1", "https://testcorp.sharepoint.com/sites/hr", "SharePoint", file_count=8500, storage_bytes=25 * (1024 ** 3))
                ],
                total_sharepoint_sites=1,
                total_sharepoint_files=8500,
                total_sharepoint_bytes=25 * (1024 ** 3),
                teams=[
                    TeamSizingRecord("t1", "IT Team", standard_channels=3, private_channels=1, estimated_messages=1500, members_count=15)
                ],
                total_teams=1,
                total_standard_channels=3,
                total_private_channels=1,
                total_team_messages=1500,
            ),
            endpoint_compliance=EndpointComplianceDiscoveryResult(
                total_devices=300,
                os_breakdown={"Windows": 160, "macOS": 40, "iOS": 60, "Android": 40},
                mobile_devices_count=100,
                desktop_devices_count=200,
                detected_mdm_solutions=["Microsoft Intune (MDM)"],
                software_deployment_methods=["Microsoft Intune", "Active Directory Group Policy (GPO)"],
            ),
        )

        rows = ChecklistMapper().build_checklist(bundle)
        self.assertGreaterEqual(len(rows), 65)

        plan = MigrationETAEngine().build_migration_plan(bundle)
        self.assertGreaterEqual(len(plan.waves), 4)

        findings = RiskAdvisor().analyze(bundle)
        self.assertGreaterEqual(len(findings), 3)

        # Verify Per-User Usage Inventory & Groups/Teams + Members Inventory
        self.assertEqual(len(bundle.user_usage_inventory), 2)
        self.assertGreaterEqual(len(bundle.groups_usage_inventory), 1)
        first_user = bundle.user_usage_inventory[0]
        self.assertGreater(first_user.mailbox_storage_gb, 0)
        self.assertGreater(first_user.total_storage_gb, 0)
        team_records = [g for g in bundle.groups_usage_inventory if g.is_team]
        self.assertGreaterEqual(len(team_records), 1)
        self.assertGreater(len(team_records[0].member_upns), 0)
        self.assertIn("Teams:", team_records[0].usage_summary)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            c_csv = ReportExporter.export_customer_template_csv(rows, tmp_path / "cust.csv")
            m_csv = ReportExporter.export_consultant_enriched_csv(rows, tmp_path / "matrix.csv")
            u_csv = ReportExporter.export_user_usage_csv(bundle, tmp_path / "users.csv")
            g_csv = ReportExporter.export_groups_teams_csv(bundle, tmp_path / "groups.csv")
            xls = ReportExporter.export_multi_tab_excel_workbook(bundle, rows, plan, findings, tmp_path / "plan.xls")
            html_rep = ReportExporter.export_executive_html_report(bundle, rows, plan, findings, tmp_path / "report.html")

            self.assertTrue(c_csv.exists() and c_csv.stat().st_size > 1000)
            self.assertTrue(m_csv.exists() and m_csv.stat().st_size > 1000)
            self.assertTrue(u_csv.exists() and u_csv.stat().st_size > 200)
            self.assertTrue(g_csv.exists() and g_csv.stat().st_size > 200)
            self.assertTrue(xls.exists() and xls.stat().st_size > 2000)
            self.assertTrue(html_rep.exists() and html_rep.stat().st_size > 2000)
            xls_text = xls.read_text(encoding="utf-8")
            self.assertIn("5_Users_And_Usage", xls_text)
            self.assertIn("6_Groups_Teams_And_Members", xls_text)

        # Verify Google Drive + BigQuery Report Back payload & Apps Script 302 redirect handling
        payload = ReportExporter.build_report_back_payload(
            bundle=bundle,
            checklist_rows=rows,
            plan=plan,
            findings=findings,
            submitted_by="admin@testcorp.com",
            notes="Unit Test Submission",
            app_surface="unit_test",
            bq_project_id="test-gcp-proj",
            bq_dataset_id="migration_discovery",
            drive_folder_id="folder-123",
        )
        self.assertIn("deliverables", payload)
        self.assertEqual(
            set(payload["deliverables"].keys()),
            {
                "customerCsv",
                "consultantCsv",
                "userUsageCsv",
                "groupsTeamsCsv",
                "excelWorkbookXml",
                "executiveHtml",
                "snapshotJson",
            },
        )
        self.assertIn("bigqueryRows", payload)
        bq_rows = payload["bigqueryRows"]
        self.assertEqual(bq_rows["assessmentSummary"]["organization_name"], "Test Enterprise Corp")
        self.assertEqual(bq_rows["assessmentSummary"]["active_users"], 250)
        self.assertEqual(len(bq_rows["checklistResponses"]), len(rows))
        self.assertEqual(len(bq_rows["migrationWaves"]), len(plan.waves))
        self.assertEqual(len(bq_rows["architectureRisks"]), len(findings))
        self.assertEqual(len(bq_rows["userUsageInventory"]), 2)
        self.assertEqual(len(bq_rows["groupsTeamsInventory"]), len(bundle.groups_usage_inventory))

        gs_code = ReportExporter.get_google_apps_script_receiver_code()
        self.assertIn("doPost", gs_code)
        self.assertIn("BigQuery.Tabledata.insertAll", gs_code)
        ddl_sql = ReportExporter.get_bigquery_ddl_schema()
        self.assertIn("CREATE TABLE IF NOT EXISTS `migration_discovery.tenant_assessments`", ddl_sql)

        # Simulate Google Apps Script POST -> JSON echo response using mock opener
        import io
        from unittest.mock import patch

        captured_requests = []

        class _DummyOpener:
            def open(self, req, timeout=45):
                captured_requests.append(req)
                resp_bytes = json.dumps(
                    {
                        "ok": True,
                        "assessmentId": payload["metadata"]["assessmentId"],
                        "drive": {
                            "uploaded": True,
                            "folderUrl": "https://drive.google.com/drive/folders/mock123",
                        },
                        "bigquery": {
                            "streamed": True,
                            "projectId": "test-gcp-proj",
                            "datasetId": "migration_discovery",
                        },
                    }
                ).encode("utf-8")
                return io.BytesIO(resp_bytes)

        with patch("urllib.request.build_opener", return_value=_DummyOpener()):
            webhook_res = ReportExporter.send_report_back_webhook(
                "https://script.google.com/macros/s/mock/exec", payload
            )
            self.assertTrue(webhook_res.get("ok"))
            self.assertEqual(
                webhook_res["drive"]["folderUrl"],
                "https://drive.google.com/drive/folders/mock123",
            )
            self.assertTrue(webhook_res["bigquery"]["streamed"])
            self.assertEqual(len(captured_requests), 1)
            sent_body = json.loads(captured_requests[0].data.decode("utf-8"))
            self.assertEqual(
                sent_body["metadata"]["assessmentId"],
                payload["metadata"]["assessmentId"],
            )

    def test_permission_revocation_proof_and_lifecycle(self) -> None:
        from core.sso_auth import SCOPE_PROFILES, compute_scope_tier_plan

        # Verify all 4 discovery levels are strictly 100% Read-Only (.Read.)
        for ro_tier in ("minimal_bootstrap", "core_least_privilege", "standard_workloads", "full_discovery"):
            plan_ro = compute_scope_tier_plan(ro_tier)
            self.assertTrue(plan_ro["isStrictlyReadOnly"])
            for sc in plan_ro["requiredScopes"]:
                self.assertIn(".Read", sc)
                self.assertNotIn("Write", sc)

        # Verify step-up delta scopes between Level 1 (minimal_bootstrap) and Level 2 (core_least_privilege)
        step_up_plan = compute_scope_tier_plan("core_least_privilege", "minimal_bootstrap")
        self.assertEqual(
            set(step_up_plan["additionalScopesNeeded"]),
            {"Group.Read.All", "GroupMember.Read.All", "Reports.Read.All", "Place.Read.All"},
        )
        self.assertIsNotNone(step_up_plan["nextHigherTier"])
        self.assertEqual(step_up_plan["nextHigherTier"]["profileKey"], "standard_workloads")

        sp_id = "sp-obj-99999"
        perm_url, prop_url = EntraPermissionLifecycleManager.build_entra_blade_urls(
            sp_id, DEFAULT_PUBLIC_CLIENT_ID
        )
        self.assertIn(sp_id, perm_url)
        self.assertIn(DEFAULT_PUBLIC_CLIENT_ID, perm_url)
        self.assertIn("Permissions", perm_url)
        self.assertIn("Properties", prop_url)

        ps_script = EntraPermissionLifecycleManager.build_verification_powershell(
            DEFAULT_PUBLIC_CLIENT_ID, sp_id
        )
        self.assertIn("Get-MgOAuth2PermissionGrant", ps_script)
        self.assertIn(DEFAULT_PUBLIC_CLIENT_ID, ps_script)

        app_perms = EntraPermissionLifecycleManager.get_app_only_permission_names()
        self.assertEqual(len(app_perms), 19)
        self.assertIn("Organization.Read.All", app_perms)
        self.assertIn("GroupMember.Read.All", app_perms)
        self.assertIn("Reports.Read.All", app_perms)
        self.assertIn("InformationProtectionPolicy.Read.All", app_perms)

        guide = EntraPermissionLifecycleManager.build_app_only_permissions_guide()
        self.assertIn("STEP 2: GRANT THESE 19 READ-ONLY MICROSOFT GRAPH 'APPLICATION' PERMISSIONS", guide)
        self.assertIn("New-MgApplication", guide)

        receipt = PermissionRevocationReceipt(
            revoked_at_iso="2026-11-09 09:00:00 UTC",
            tenant_id="11111111-2222-3333-4444-555555555555",
            organization_name="Test Enterprise Corp",
            default_domain="testcorp.com",
            admin_upn="admin@testcorp.com",
            client_id=DEFAULT_PUBLIC_CLIENT_ID,
            sp_object_id=sp_id,
            app_display_name="Microsoft Graph Command Line Tools",
            is_shared_microsoft_cli=True,
            grants_found_before=[
                {
                    "id": "grant-123",
                    "consentType": "AllPrincipals",
                    "scope": "User.Read.All Directory.Read.All Reports.Read.All",
                }
            ],
            revocation_actions=[
                RevocationActionRecord(
                    action_type="Revoke Delegated OAuth2 Permission Grant",
                    target_id="grant-123",
                    endpoint="DELETE /v1.0/oauth2PermissionGrants/grant-123",
                    consent_type="AllPrincipals (Tenant-Wide Admin Consent)",
                    scopes_or_role="User.Read.All Directory.Read.All Reports.Read.All",
                    http_status=204,
                    succeeded=True,
                    graph_request_id="corr-id-abc-789",
                    timestamp_iso="2026-11-09 09:00:01 UTC",
                )
            ],
            local_cache_cleared=True,
            grants_remaining_after=[],
            verified_zero_permissions=True,
            verification_note="VERIFIED: Live post-revocation query returned 0 active permission grants.",
            entra_permissions_blade_url=perm_url,
            entra_properties_blade_url=prop_url,
            verification_powershell_script=ps_script,
        )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cert_html = ReportExporter.export_permission_revocation_proof_html(
                receipt, tmp_path / "cert.html"
            )
            cert_json = ReportExporter.export_permission_revocation_proof_json(
                receipt, tmp_path / "cert.json"
            )
            self.assertTrue(cert_html.exists() and cert_html.stat().st_size > 2000)
            self.assertTrue(cert_json.exists() and cert_json.stat().st_size > 500)
            html_text = cert_html.read_text(encoding="utf-8")
            self.assertIn("VERIFIED OFFBOARDING: ZERO ACTIVE PERMISSIONS REMAINING", html_text)
            self.assertIn("corr-id-abc-789", html_text)


if __name__ == "__main__":
    unittest.main()
