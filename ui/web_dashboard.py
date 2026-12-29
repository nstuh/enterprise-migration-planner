"""Local Web Dashboard Server (http://localhost:8765) for Enterprise Automated Discovery & Migration Planner."""

from __future__ import annotations

import http.server
import json
import tempfile
import threading
import urllib.parse
import webbrowser
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List, Optional

from collectors.orchestrator import DiscoveryOrchestrator, TenantDiscoveryBundle
from core.graph_client import GraphClient
from core.permission_lifecycle import (
    EntraPermissionLifecycleManager,
    PermissionRevocationReceipt,
)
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
from planner.checklist_mapper import ChecklistMapper, ChecklistRow
from planner.eta_engine import (
    MigrationETAEngine,
    TenantMigrationPlanSummary,
    format_duration_dhms,
)
from planner.risk_advisor import ArchitectureFinding, RiskAdvisor


class _AppState:
    def __init__(self) -> None:
        self.auth = EntraAuthManager()
        self.auth.try_restore_cached_session()
        self.is_running_discovery = False
        self.progress_pct = 0.0
        self.progress_msg = "Ready. Sign in with Microsoft Single Sign-On to scan your tenant."
        self.device_code_info: Optional[Dict[str, str]] = None
        self.last_error: str = ""

        self.bundle: Optional[TenantDiscoveryBundle] = None
        self.checklist_rows: List[ChecklistRow] = ChecklistMapper().build_checklist(
            TenantDiscoveryBundle()
        )
        self.migration_plan: Optional[TenantMigrationPlanSummary] = None
        self.findings: List[ArchitectureFinding] = []
        self.last_revocation_receipt: Optional[PermissionRevocationReceipt] = None


STATE = _AppState()


INDEX_HTML = """<!DOCTYPE html>
<html lang="tr">
<head>
  <meta charset="utf-8">
  <title>GLOBAL IT — Enterprise Automated Discovery & Google Workspace Migration Planner</title>
  <style>
    :root {
      --bg: #f4f5f7; --card: #ffffff; --border: #e5e7eb;
      --text: #1f2937; --muted: #6b7280; --primary: #d32f2f;
      --green: #1e8e3e; --amber: #d97706; --red: #dc2626;
    }
    * { box-sizing: border-box; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
      background: var(--bg); color: var(--text); margin: 0; padding: 20px 28px;
    }
    .topbar {
      background: var(--card); border: 1px solid var(--border);
      border-radius: 12px; padding: 18px 22px; margin-bottom: 16px;
      box-shadow: 0 1px 3px rgba(15,23,42,0.04);
    }
    .topbar-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; }
    .topbar-header h1 { font-size: 18px; margin: 0; color: #111827; }
    .badge-status {
      padding: 6px 12px; border-radius: 20px; font-size: 13px; font-weight: 600;
      background: #f3f4f6; color: #4b5563; border: 1px solid var(--border);
    }
    .badge-status.connected { background: #ecfdf5; color: #047857; border: 1px solid #a7f3d0; }
    .mode-switch {
      display: inline-flex; background: #f3f4f6; border: 1px solid var(--border);
      border-radius: 8px; padding: 3px; gap: 4px;
    }
    .mode-btn {
      background: transparent; color: var(--muted); border: none;
      padding: 6px 14px; border-radius: 6px; font-size: 13px; font-weight: 600; cursor: pointer;
    }
    .mode-btn.active { background: var(--primary); color: #fff; }
    .controls-row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
    input, select {
      background: #ffffff; border: 1px solid #d1d5db; color: var(--text);
      padding: 8px 12px; border-radius: 6px; font-size: 13px;
    }
    button {
      background: var(--primary); color: #fff; border: none;
      padding: 9px 16px; border-radius: 6px; font-size: 13px; font-weight: 600;
      cursor: pointer; transition: opacity 0.15s;
    }
    button:hover { opacity: 0.92; }
    button.teal { background: #0d9488; }
    button.green { background: #1e8e3e; font-size: 14px; padding: 10px 20px; }
    button.indigo { background: #1a73e8; }
    button.gray { background: #f3f4f6; color: #374151; border: 1px solid #d1d5db; }
    .progress-box {
      background: var(--card); border: 1px solid var(--border);
      border-radius: 10px; padding: 14px 20px; margin-bottom: 16px;
      display: flex; align-items: center; gap: 16px;
    }
    .progress-bar-outer {
      flex: 1; height: 10px; background: #e5e7eb; border-radius: 6px; overflow: hidden;
    }
    .progress-bar-inner { height: 100%; background: var(--primary); width: 0%; transition: width 0.3s; }
    .tabs { display: flex; gap: 8px; margin-bottom: 14px; }
    .tab-btn {
      background: var(--card); border: 1px solid var(--border); color: var(--muted);
      padding: 10px 18px; border-radius: 8px; cursor: pointer; font-weight: 600;
    }
    .tab-btn.active { background: #fdecec; color: var(--primary); border-color: #fecaca; font-weight: 700; }
    .panel { display: none; background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 20px; }
    .panel.active { display: block; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 10px; background: #ffffff; }
    th { background: #f8f9fa; color: #374151; text-align: left; padding: 10px 12px; border-bottom: 2px solid var(--border); }
    td { padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; line-height: 1.45; color: #1f2937; }
    .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin-bottom: 18px; }
    .kpi-card { background: #ffffff; border: 1px solid var(--border); border-radius: 8px; padding: 14px 16px; }
    .kpi-card .k-label { font-size: 11px; text-transform: uppercase; color: var(--muted); font-weight: 600; }
    .kpi-card .k-val { font-size: 22px; font-weight: 800; margin-top: 4px; color: var(--primary); }
    .kpi-card .k-sub { font-size: 12px; color: #047857; margin-top: 3px; font-weight: 600; }
    .device-banner {
      display: none; background: #ecfdf5; border: 1px solid #10b981;
      padding: 12px 18px; border-radius: 8px; margin-top: 12px; font-size: 14px; color: #065f46;
    }
  </style>
</head>
<body>
  <div class="topbar">
    <div class="topbar-header">
      <div style="display:flex;align-items:center;gap:18px;flex-wrap:wrap;">
        <div style="font-size:21px;font-weight:800;letter-spacing:0.14em;"><span style="color:#5f6368;">GLOBAL</span><span style="color:#d32f2f;">IT</span></div>
        <h1>Microsoft Entra ID / M365 Tenant Connection</h1>
        <div class="mode-switch">
          <button id="modeSsoBtn" class="mode-btn active" onclick="setAuthMode('sso')">Microsoft Single Sign-On (Interactive)</button>
          <button id="modeAppBtn" class="mode-btn" onclick="setAuthMode('app')">App-Only (Client ID &amp; Secret)</button>
        </div>
      </div>
      <div style="display:flex;align-items:center;gap:10px;">
        <div id="authBadge" class="badge-status">Not Signed In</div>
        <button class="gray" style="padding:6px 12px;font-size:12px;" onclick="signOut()">Sign Out</button>
      </div>
    </div>

    <!-- Mode A: Interactive Microsoft Single Sign-On (Default) -->
    <div id="ssoControls" class="controls-row">
      <label>Execution Style (Read-Only Scopes):
        <select id="scopeSelect">
          <option value="minimal_bootstrap">Level 1: Basic Directory &amp; Users Read-Only (4 Scopes)</option>
          <option value="core_least_privilege">Level 2: Users, Groups/Teams Members &amp; Usage Read-Only (8 Scopes)</option>
          <option value="standard_workloads">Level 3: Workloads, SharePoint, Teams &amp; SSO Read-Only (13 Scopes)</option>
          <option value="full_discovery" selected>Level 4: Full Enterprise Read-Only Discovery (18 Scopes — 100% Read-Only)</option>
          <option value="permission_lifecycle">Level 5 (Step-Up): Automated API Grant Revocation</option>
        </select>
      </label>
      <label style="font-size:13px;"><input type="checkbox" id="consentChk"> Prompt Admin Consent</label>
      <div style="margin-left:auto;display:flex;gap:8px;">
        <button onclick="startDeviceCodeSSO()">🔗 Generate Remote Customer Sign-In Link &amp; Code</button>
        <button class="gray" onclick="startBrowserSSO()">🖥 Local Browser SSO (This Mac)</button>
      </div>
    </div>

    <!-- Mode B: App-Only Service Principal (Hidden Until Switched) -->
    <div id="appSecretControls" style="display:none;flex-direction:column;gap:10px;padding-top:4px;">
      <div class="controls-row" style="padding-top:0;">
        <label>Tenant ID / Domain: <input id="tenantInput" placeholder="e.g. o365.globalit.com.tr" style="width:205px"></label>
        <label>Application (Client) ID: <input id="clientIdInput" placeholder="Paste new App Registration Client ID" style="width:270px"></label>
        <label>Client Secret: <input id="clientSecretInput" type="password" placeholder="Paste Client Secret Value" style="width:210px"></label>
        <div style="margin-left:auto;display:flex;gap:8px;">
          <button class="teal" onclick="showAndCopyAppOnlyGuide(this)">📋 Copy 18 Required Permissions</button>
          <button onclick="connectAppOnly()">Connect with App Secret</button>
        </div>
      </div>
      <div style="background:#0f2942;border:1px solid #0284c7;border-radius:8px;padding:10px 14px;font-size:12.5px;color:#38bdf8;line-height:1.5;">
        <strong>Required Microsoft Graph 'Application' Permissions (Grant Admin Consent in Entra &rarr; App registrations &rarr; API permissions):</strong><br>
        <span id="appPermsInlineList">Organization.Read.All, Domain.Read.All, User.Read.All, Group.Read.All, Directory.Read.All, Application.Read.All, RoleManagement.Read.Directory, Policy.Read.All, AuditLog.Read.All, Reports.Read.All, Place.Read.All, Sites.Read.All, Team.ReadBasic.All, Channel.ReadBasic.All, TeamsAppInstallation.ReadForTeam.All, DeviceManagementManagedDevices.Read.All, DeviceManagementConfiguration.Read.All, InformationProtectionPolicy.Read.All</span>
      </div>
    </div>

    <div id="deviceBanner" class="device-banner"></div>
  </div>

  <div class="progress-box">
    <button class="green" onclick="runDiscovery()">▶ Run Automated Tenant Discovery</button>
    <div style="flex:1;">
      <div class="progress-bar-outer"><div id="progBar" class="progress-bar-inner"></div></div>
      <div id="progText" style="font-size:12px;color:#cbd5e1;margin-top:6px;">Ready.</div>
    </div>
    <button class="indigo" onclick="window.location='/api/export/customer_csv'">⬇ Customer CSV</button>
    <button class="indigo" onclick="window.location='/api/export/user_usage_csv'">👥 Users CSV</button>
    <button class="indigo" onclick="window.location='/api/export/groups_teams_csv'">👪 Groups/Teams CSV</button>
    <button class="indigo" onclick="window.location='/api/export/excel'">⬇ Multi-Tab Excel (.xls)</button>
    <button class="indigo" onclick="window.open('/api/export/html', '_blank')">⬇ Executive Report</button>
    <button style="background:linear-gradient(135deg,#059669,#2563eb)" onclick="openReportBackModal()">📤 Report Back (Drive + BigQuery)</button>
    <button style="background:#be123c" onclick="wipeScreenData()">🧹 Wipe Screen Data</button>
    <button style="background:#dc2626" onclick="revokePermissionsAndProof()">🛡 Revoke Permissions & Proof</button>
  </div>

  <!-- Modal: Report Back to Google Drive & BigQuery -->
  <div id="reportBackModal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,0.75);z-index:1000;align-items:center;justify-content:center;padding:20px;">
    <div style="background:var(--card);border:1px solid var(--border);border-radius:12px;max-width:820px;width:100%;max-height:88vh;overflow-y:auto;padding:22px;">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
        <div>
          <h3 style="margin:0;">📤 Report Back Assessment to Google Drive &amp; BigQuery</h3>
          <div style="font-size:12px;color:var(--muted);margin-top:3px;">Sends all 5 deliverables to your Google Drive folder and streams 73+ checklist answers, waves, and risks into BigQuery.</div>
        </div>
        <button class="gray" onclick="closeReportBackModal()">Close</button>
      </div>
      <div style="display:flex;gap:16px;flex-wrap:wrap;margin-bottom:12px;background:#0f172a;border:1px solid var(--border);border-radius:8px;padding:10px 14px;">
        <label style="font-size:13px;font-weight:600;cursor:pointer;"><input type="checkbox" id="rbDriveChk" checked> 📁 Upload 5 Deliverables to Google Drive</label>
        <label style="font-size:13px;font-weight:600;cursor:pointer;"><input type="checkbox" id="rbBqChk" checked> 📊 Stream Telemetry &amp; 73 Checklist Rows to BigQuery</label>
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:12px;">
        <div style="grid-column:span 2;">
          <label style="font-size:12px;color:#93c5fd;font-weight:600;display:block;margin-bottom:4px;">Serverless Relay Webhook URL (Google Apps Script <code>/exec</code> or Cloud Function URL):</label>
          <input id="rbWebhookInput" placeholder="https://script.google.com/macros/s/AKfycb.../exec" style="width:100%;font-family:monospace;">
        </div>
        <div>
          <label style="font-size:12px;color:var(--muted);display:block;margin-bottom:4px;">Submitted By (Email / Name):</label>
          <input id="rbSubmittedByInput" placeholder="admin@customer.com" style="width:100%;">
        </div>
        <div>
          <label style="font-size:12px;color:var(--muted);display:block;margin-bottom:4px;">Assessment Notes (Optional):</label>
          <input id="rbNotesInput" placeholder="Phase 1 Discovery Complete" style="width:100%;">
        </div>
        <div>
          <label style="font-size:12px;color:var(--muted);display:block;margin-bottom:4px;">BigQuery Project ID (Optional override):</label>
          <input id="rbBqProjectInput" placeholder="my-gcp-project" style="width:100%;font-family:monospace;">
        </div>
        <div>
          <label style="font-size:12px;color:var(--muted);display:block;margin-bottom:4px;">BigQuery Dataset ID / Drive Folder ID:</label>
          <div style="display:flex;gap:6px;">
            <input id="rbBqDatasetInput" value="migration_discovery" placeholder="migration_discovery" style="width:50%;font-family:monospace;">
            <input id="rbDriveFolderInput" placeholder="Optional Drive Folder ID" style="width:50%;font-family:monospace;">
          </div>
        </div>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;">
        <button class="green" id="rbSendBtn" onclick="sendReportBack()">🚀 Send Assessment to Google Drive &amp; BigQuery</button>
        <button class="teal" onclick="copyAppsScriptCode(this)">📋 Copy Google Apps Script Receiver (Code.gs)</button>
      </div>
      <div id="rbResultBox" style="display:none;margin-bottom:10px;"></div>
      <pre id="rbGuidePre" style="background:#0f172a;padding:12px;border-radius:8px;border:1px solid var(--border);color:#cbd5e1;font-size:12px;white-space:pre-wrap;max-height:200px;overflow-y:auto;"></pre>
    </div>
  </div>

  <div class="tabs">
    <div class="tab-btn active" onclick="switchTab('checklist', this)">1. Customer Deployment Checklist (Auto-Populated)</div>
    <div class="tab-btn" onclick="switchTab('waves', this)">2. Google Migration Planner — Waves & ETAs</div>
    <div class="tab-btn" onclick="switchTab('risks', this)">3. Architecture & Risk Advisor</div>
    <div class="tab-btn" onclick="switchTab('offboarding', this); inspectPermissions();">4. Entra Enterprise App & Offboarding Proof</div>
  </div>

  <div id="tab-checklist" class="panel active">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
      <input id="searchBox" placeholder="Filter questions, sections, or answers..." style="width:360px;" oninput="renderChecklist()">
      <span id="checklistCount" style="color:var(--muted);font-size:13px;">0 items</span>
    </div>
    <table>
      <thead>
        <tr>
          <th style="width:16%">Section</th>
          <th style="width:24%">Question</th>
          <th style="width:8%">Yes/No</th>
          <th style="width:26%">Discovered Details (Editable)</th>
          <th style="width:10%">Source</th>
          <th style="width:16%">GWS Recommendation</th>
        </tr>
      </thead>
      <tbody id="checklistBody"></tbody>
    </table>
  </div>

  <div id="tab-waves" class="panel">
    <div id="kpiGrid" class="kpis"></div>
    <table>
      <thead>
        <tr>
          <th>Wave</th><th>Wave Name</th><th>Workload</th><th>Count</th><th>Items / Files</th><th>Volume (GB)</th><th>Full ETA</th><th>Pre-Stage (90%)</th><th>Delta Cutover (10%)</th>
        </tr>
      </thead>
      <tbody id="wavesBody"></tbody>
    </table>
  </div>

  <div id="tab-risks" class="panel">
    <table>
      <thead>
        <tr>
          <th style="width:10%">Severity</th><th style="width:22%">Category & Title</th><th style="width:30%">Discovered Tenant State</th><th style="width:38%">Google Workspace Recommendation</th>
        </tr>
      </thead>
      <tbody id="risksBody"></tbody>
    </table>
  </div>

  <div id="tab-offboarding" class="panel">
    <div style="display:flex;gap:10px;margin-bottom:14px;flex-wrap:wrap;">
      <button class="teal" onclick="showAndCopyAppOnlyGuide()">📋 Show App-Only Required Permissions Guide (18)</button>
      <button onclick="inspectPermissions()">🔍 Refresh Enterprise App & Active Grants</button>
      <button class="teal" onclick="registerDedicatedApp()">🏷 Register Dedicated 'Enterprise Migration Planner' App in Entra</button>
      <button style="background:#dc2626" onclick="revokePermissionsAndProof()">🛡 Revoke All Tenant Permissions & Export Offboarding Certificate</button>
    </div>
    <pre id="offboardingPre" style="background:#0f172a;padding:18px;border-radius:8px;border:1px solid var(--border);color:#e2e8f0;white-space:pre-wrap;font-size:13px;line-height:1.5;">Click "Refresh Enterprise App & Active Grants" to inspect the active Service Principal, OAuth2 Permission Grants, Entra Portal deep-links, and PowerShell verification script.</pre>
  </div>

  <!-- Bottom Section: Extended Source Tenant Deep-Dive (Placeholder Section) -->
  <div style="margin-top:20px;background:var(--card);border:1px solid var(--border);border-radius:12px;padding:20px;">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
      <h2 style="font-size:17px;margin:0;color:#60a5fa;">Extended Source Tenant Deep-Dive Checks (Placeholder Section)</h2>
      <span style="font-size:12px;background:#0f172a;color:#38bdf8;border:1px solid #0284c7;padding:4px 10px;border-radius:999px;">8 Deep-Dive M365 &rarr; Google Workspace Readiness Checks</span>
    </div>
    <table>
      <thead>
        <tr>
          <th style="width:26%">Deep-Dive Inspection Area</th>
          <th style="width:10%">Status</th>
          <th style="width:32%">Source Tenant Inspection Scope / Placeholder</th>
          <th style="width:12%">Graph Endpoint</th>
          <th style="width:20%">Google Workspace Mapping</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td><strong>1. Detailed Conditional Access Policy Matrix</strong></td>
          <td><span style="color:#f59e0b;font-weight:600;">Placeholder</span></td>
          <td>Per-policy breakdown: State (Enabled / Report-Only), Target Cloud Apps (All vs. Office 365), Device Platforms, Client App Types, Grant Controls (MFA / Compliant Device / Auth Strength), Session Controls, and Break-Glass Exclusions.</td>
          <td><small style="color:#94a3b8">/v1.0/identity/conditionalAccess/policies</small></td>
          <td>Policies on 'All cloud apps' apply to Google SAML SSO; 'Office 365'-only policies map to Google Context-Aware Access (CAA).</td>
        </tr>
        <tr>
          <td><strong>2. Exchange Identity Traps: Aliases, UPN!=SMTP &amp; Equipment</strong></td>
          <td><span style="color:#f59e0b;font-weight:600;">Placeholder</span></td>
          <td>Users where sign-in UPN differs from Primary SMTP email, secondary <code>proxyAddresses</code> aliases, Exchange Online Archive mailboxes (&gt;50GB/100GB), and Equipment resources.</td>
          <td><small style="color:#94a3b8">/v1.0/users &amp; /places/microsoft.graph.equipment</small></td>
          <td>Resolve UPN/email mismatches before SAML SSO and provision all secondary aliases prior to Dual/Split Delivery.</td>
        </tr>
        <tr>
          <td><strong>3. Third-Party OAuth2 App &amp; Shadow IT Audit</strong></td>
          <td><span style="color:#f59e0b;font-weight:600;">Placeholder</span></td>
          <td>Categorize all active OAuth2 grants by Mail/SMTP/IMAP, Calendar, and OneDrive/SharePoint scopes, plus End-User OAuth Self-Consent policy.</td>
          <td><small style="color:#94a3b8">/v1.0/oauth2PermissionGrants &amp; /policies/authorizationPolicy</small></td>
          <td>Re-point 3rd-party CRM/scanner/calendar OAuth apps to Google APIs and configure Google Admin API Controls.</td>
        </tr>
        <tr>
          <td><strong>4. SharePoint &amp; OneDrive External Sharing &amp; Site Templates</strong></td>
          <td><span style="color:#f59e0b;font-weight:600;">Placeholder</span></td>
          <td>Tenant external sharing posture (Anyone links vs. Existing Guests), allowed/blocked external domains, and Communication Sites vs. Team Sites breakdown.</td>
          <td><small style="color:#94a3b8">/v1.0/admin/sharepoint/settings &amp; /sites</small></td>
          <td>Map external sharing rules to Google Drive Sharing policies; Communication Sites &rarr; Google Sites, Team Sites &rarr; Shared Drives.</td>
        </tr>
        <tr>
          <td><strong>5. Federation / Upstream IdP &amp; Hybrid AD Sync Health</strong></td>
          <td><span style="color:#f59e0b;font-weight:600;">Placeholder</span></td>
          <td>Inspect Federated domain STS configuration (ADFS, Okta, PingFederate, Duo issuer URLs) and Entra Connect last sync health (&lt;24h).</td>
          <td><small style="color:#94a3b8">/v1.0/domains/{id}/federationConfiguration</small></td>
          <td>Determine whether Google Workspace federates directly with the upstream IdP (Okta/Ping/ADFS) or via Entra ID.</td>
        </tr>
        <tr>
          <td><strong>6. B2B External Collaboration &amp; Guest Invite Policy</strong></td>
          <td><span style="color:#f59e0b;font-weight:600;">Placeholder</span></td>
          <td>Inspect <code>allowInvitesFrom</code> policy (everyone, adminsAndGuestInviters, adminsOnly, none) and external B2B guest domain distribution (<code>#EXT#</code>).</td>
          <td><small style="color:#94a3b8">/v1.0/policies/authorizationPolicy</small></td>
          <td>Align guest collaboration boundaries with Google Drive Visitor Sharing and External Google Chat Spaces.</td>
        </tr>
        <tr>
          <td><strong>7. Intune Mobile App Protection (MAM / BYOD) &amp; Browser Profiles</strong></td>
          <td><span style="color:#f59e0b;font-weight:600;">Placeholder</span></td>
          <td>BYOD Mobile App Protection Policies (iOS/Android PIN, copy-paste block without MDM enrollment) and managed Chrome/Edge ADMX profiles.</td>
          <td><small style="color:#94a3b8">/v1.0/deviceAppManagement/managedAppPolicies</small></td>
          <td>Replicate BYOD controls in Google Endpoint Management (Work Profile / Basic-Advanced Mobile) &amp; Chrome Enterprise Core (CBCM).</td>
        </tr>
        <tr>
          <td><strong>8. Microsoft Purview Encryption Blockers &amp; Legal Holds</strong></td>
          <td><span style="color:#f59e0b;font-weight:600;">Placeholder</span></td>
          <td>Sensitivity labels enforcing RMS encryption on Office files, Retention label durations, and active eDiscovery cases / holds.</td>
          <td><small style="color:#94a3b8">/beta/security/informationProtection/sensitivityLabels</small></td>
          <td>Decrypt RMS-encrypted files prior to Drive migration (or map to Google CSE) and configure Google Vault Holds &amp; Retention rules.</td>
        </tr>
      </tbody>
    </table>
  </div>

  <script>
    let appData = { checklist: [], waves: [], findings: [], kpis: {} };

    function switchTab(name, btn) {
      document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      document.getElementById('tab-' + name).classList.add('active');
      btn.classList.add('active');
    }

    async function inspectPermissions() {
      const pre = document.getElementById('offboardingPre');
      pre.textContent = 'Querying live Microsoft Graph for Service Principal and OAuth2 Permission Grants...';
      const r = await fetch('/api/permissions/inspect');
      const d = await r.json();
      pre.textContent = d.report || JSON.stringify(d, null, 2);
    }

    async function registerDedicatedApp() {
      const r = await fetch('/api/permissions/register_app', {method: 'POST'});
      const d = await r.json();
      document.getElementById('offboardingPre').textContent = d.report || JSON.stringify(d, null, 2);
    }

    async function wipeScreenData(afterRevoke = false) {
      const promptMsg = afterRevoke
        ? 'Permissions have been revoked in Microsoft Entra. Would you like to wipe all discovered tenant data from the screen and memory now? (Click Cancel to export deliverables first, or OK to wipe now.)'
        : 'Wipe all discovered tenant data (users, groups, checklist answers, waves) from the screen and server memory now?';
      if (!confirm(promptMsg)) return;
      await fetch('/api/wipe_data', {method: 'POST'});
      appData = { checklist: [], waves: [], findings: [], kpis: {}, users_inventory: [], groups_inventory: [] };
      document.getElementById('checklistBody').innerHTML = '<tr><td colspan="6" style="text-align:center;color:#34d399;font-weight:700;padding:18px;">🔒 All tenant data wiped from screen and memory.</td></tr>';
      document.getElementById('wavesBody').innerHTML = '';
      document.getElementById('risksBody').innerHTML = '';
      document.getElementById('kpiGrid').innerHTML = '';
    }

    async function revokePermissionsAndProof() {
      if (!confirm('Revoke all OAuth2 permission grants in the tenant, clear the local session cache, and generate the Client Permission Revocation Certificate?')) return;
      const r = await fetch('/api/permissions/revoke', {method: 'POST'});
      const d = await r.json();
      document.getElementById('offboardingPre').textContent = d.report || JSON.stringify(d, null, 2);
      if (d.certificate_ready) {
        window.open('/api/export/revocation_html', '_blank');
      }
      await wipeScreenData(true);
    }

    let cachedAppsScriptCode = '';

    async function openReportBackModal() {
      document.getElementById('reportBackModal').style.display = 'flex';
      const r = await fetch('/api/report_back/setup');
      const d = await r.json();
      cachedAppsScriptCode = d.apps_script_code || '';
      document.getElementById('rbGuidePre').textContent = d.setup_guide || '';
      const wh = document.getElementById('rbWebhookInput');
      if (!wh.value) wh.value = localStorage.getItem('emp_report_back_url') || d.default_webhook_url || '';
      const bqp = document.getElementById('rbBqProjectInput');
      if (!bqp.value) bqp.value = localStorage.getItem('emp_bq_project_id') || d.default_bq_project_id || '';
      const bqd = document.getElementById('rbBqDatasetInput');
      if (!bqd.value) bqd.value = localStorage.getItem('emp_bq_dataset_id') || d.default_bq_dataset_id || 'migration_discovery';
      const df = document.getElementById('rbDriveFolderInput');
      if (!df.value) df.value = localStorage.getItem('emp_drive_folder_id') || d.default_drive_folder_id || '';
      const sub = document.getElementById('rbSubmittedByInput');
      if (!sub.value && d.user_principal_name) sub.value = d.user_principal_name;
    }

    function closeReportBackModal() {
      document.getElementById('reportBackModal').style.display = 'none';
    }

    function copyAppsScriptCode(btn) {
      if (cachedAppsScriptCode) {
        navigator.clipboard.writeText(cachedAppsScriptCode);
        document.getElementById('rbGuidePre').textContent = cachedAppsScriptCode;
      }
      if (btn) {
        const orig = btn.textContent;
        btn.textContent = '✓ Copied Code.gs to Clipboard!';
        setTimeout(() => { btn.textContent = orig; }, 2500);
      }
    }

    async function sendReportBack() {
      const box = document.getElementById('rbResultBox');
      const btn = document.getElementById('rbSendBtn');
      const webhookUrl = document.getElementById('rbWebhookInput').value.trim();
      const submittedBy = document.getElementById('rbSubmittedByInput').value.trim();
      const notes = document.getElementById('rbNotesInput').value.trim();
      const bqProjectId = document.getElementById('rbBqProjectInput').value.trim();
      const bqDatasetId = document.getElementById('rbBqDatasetInput').value.trim() || 'migration_discovery';
      const driveFolderId = document.getElementById('rbDriveFolderInput').value.trim();
      const enableDrive = document.getElementById('rbDriveChk').checked;
      const enableBigQuery = document.getElementById('rbBqChk').checked;

      if (webhookUrl) localStorage.setItem('emp_report_back_url', webhookUrl);
      if (bqProjectId) localStorage.setItem('emp_bq_project_id', bqProjectId);
      if (bqDatasetId) localStorage.setItem('emp_bq_dataset_id', bqDatasetId);
      if (driveFolderId) localStorage.setItem('emp_drive_folder_id', driveFolderId);

      btn.disabled = true;
      btn.textContent = '⏳ Uploading to Google Drive & Streaming to BigQuery...';
      box.style.display = 'block';
      box.innerHTML = '<div style="padding:10px;background:#0f2942;border:1px solid #0284c7;border-radius:8px;color:#38bdf8;font-size:13px;">Transmitting assessment deliverables &amp; BigQuery rows...</div>';

      try {
        const r = await fetch('/api/report_back', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({
            webhook_url: webhookUrl,
            submitted_by: submittedBy,
            notes: notes,
            bq_project_id: bqProjectId,
            bq_dataset_id: bqDatasetId,
            drive_folder_id: driveFolderId,
            enable_drive: enableDrive,
            enable_bigquery: enableBigQuery
          })
        });
        const d = await r.json();
        if (!d.ok) throw new Error(d.error || 'Report back failed');
        const res = d.result || {};
        const drive = res.drive || {};
        const bq = res.bigquery || {};
        const folderHtml = drive.folderUrl
          ? `<div style="margin-top:6px;">📁 <strong>Google Drive Folder:</strong> <a href="${drive.folderUrl}" target="_blank" style="color:#34d399;font-weight:700;">Open ${drive.folderName || 'Tenant Folder'} &rarr;</a></div>`
          : '';
        const bqHtml = bq.streamed
          ? `<div style="margin-top:4px;">📊 <strong>BigQuery Streamed:</strong> <code>${bq.projectId}.${bq.datasetId}</code></div>`
          : (bq.message ? `<div style="margin-top:4px;">📊 <strong>BigQuery:</strong> ${bq.message}</div>` : '');
        box.innerHTML = `<div style="padding:12px;background:rgba(16,185,129,0.18);border:1px solid #10b981;border-radius:8px;color:#ecfdf5;font-size:13px;">
          <div style="font-weight:700;color:#34d399;">✓ Assessment Sent! (ID: <code>${res.assessmentId || d.assessment_id}</code>)</div>
          ${folderHtml}${bqHtml}
        </div>`;
      } catch (e) {
        box.innerHTML = `<div style="padding:12px;background:rgba(239,68,68,0.18);border:1px solid #ef4444;border-radius:8px;color:#fca5a5;font-size:13px;"><strong>Error:</strong> ${e.message}</div>`;
      } finally {
        btn.disabled = false;
        btn.textContent = '🚀 Send Assessment to Google Drive & BigQuery';
      }
    }

    async function pollStatus() {
      try {
        const r = await fetch('/api/status');
        const d = await r.json();
        const badge = document.getElementById('authBadge');
        if (d.authenticated) {
          badge.className = 'badge-status connected';
          badge.textContent = `✓ Connected: ${d.user_principal_name} (${d.tenant_id.slice(0, 14)}...) | ${d.scopes_count} scopes`;
        } else {
          badge.className = 'badge-status';
          badge.textContent = 'Not Signed In';
        }
        document.getElementById('progBar').style.width = Math.round((d.progress_pct || 0) * 100) + '%';
        document.getElementById('progText').textContent = d.progress_msg || '';

        const banner = document.getElementById('deviceBanner');
        if (d.device_code) {
          banner.style.display = 'flex';
          banner.style.justifyContent = 'space-between';
          banner.style.alignItems = 'center';
          banner.innerHTML = `
            <div>
              <strong>Send to Customer ➜</strong> Open <a href="${d.device_code.verification_uri}" target="_blank" style="color:#5eead4">${d.device_code.verification_uri}</a>
              and enter one-time code: <strong style="font-size:18px;letter-spacing:2px;color:#fff;margin-left:6px;">${d.device_code.user_code}</strong>
            </div>
            <button class="teal" onclick="copyCustomerMsg('${d.device_code.verification_uri}', '${d.device_code.user_code}', this)">📋 Copy Message for Customer</button>
          `;
        } else {
          banner.style.display = 'none';
        }

        if (d.has_results && appData.checklist.length === 0 && !d.is_running_discovery) {
          await loadResults();
        }
      } catch (e) {}
    }

    function copyCustomerMsg(url, code, btn) {
      const msg = `Please sign in to authorize the read-only Microsoft 365 Discovery Assessment:\\n1. Open link: ${url}\\n2. Enter code: ${code}`;
      navigator.clipboard.writeText(msg);
      btn.textContent = '✓ Copied to Clipboard!';
    }

    async function showAndCopyAppOnlyGuide(btn) {
      const r = await fetch('/api/permissions/app_only_guide');
      const d = await r.json();
      if (d.permissions_csv) {
        navigator.clipboard.writeText(d.permissions_csv);
      }
      if (btn) {
        btn.textContent = '✓ 18 Permissions Copied!';
        setTimeout(() => { btn.textContent = '📋 Copy 18 Required Permissions'; }, 2800);
      }
      document.getElementById('offboardingPre').textContent = d.guide || '';
      const tabBtns = document.querySelectorAll('.tab-btn');
      if (tabBtns.length >= 4) {
        switchTab('offboarding', tabBtns[3]);
      }
    }

    function setAuthMode(mode) {
      if (mode === 'app') {
        document.getElementById('ssoControls').style.display = 'none';
        document.getElementById('appSecretControls').style.display = 'flex';
        document.getElementById('modeSsoBtn').classList.remove('active');
        document.getElementById('modeAppBtn').classList.add('active');
        showAndCopyAppOnlyGuide();
      } else {
        document.getElementById('appSecretControls').style.display = 'none';
        document.getElementById('ssoControls').style.display = 'flex';
        document.getElementById('modeAppBtn').classList.remove('active');
        document.getElementById('modeSsoBtn').classList.add('active');
      }
    }

    async function startBrowserSSO() {
      const prof = document.getElementById('scopeSelect').value;
      const spRes = await fetch('/api/permissions/scope_plan?profile=' + encodeURIComponent(prof));
      const sp = await spRes.json();
      const nextMsg = sp.nextHigherTier ? `\n\nNext Higher Level (${sp.nextHigherTier.title}) would require +${sp.nextHigherTier.additionalScopesRequired.length} extra scope(s): ${sp.nextHigherTier.additionalScopesRequired.join(', ')}` : '';
      if (!confirm(`Pre-Entra Scope Review (${sp.title}):\nAccess Policy: ${sp.isStrictlyReadOnly ? '100% Read-Only' : 'Step-Up Revocation'}\n\nScopes to be requested:\n• ${(sp.requiredScopes || []).join('\n• ')}${nextMsg}\n\nProceed to Microsoft Entra ID?`)) return;
      await fetch('/api/sso/browser', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
          tenant_id: 'organizations',
          login_hint: '',
          scope_profile: prof,
          prompt_consent: document.getElementById('consentChk').checked
        })
      });
    }

    async function startDeviceCodeSSO() {
      const prof = document.getElementById('scopeSelect').value;
      const spRes = await fetch('/api/permissions/scope_plan?profile=' + encodeURIComponent(prof));
      const sp = await spRes.json();
      const nextMsg = sp.nextHigherTier ? `\n\nNext Higher Level (${sp.nextHigherTier.title}) would require +${sp.nextHigherTier.additionalScopesRequired.length} extra scope(s): ${sp.nextHigherTier.additionalScopesRequired.join(', ')}` : '';
      if (!confirm(`Pre-Entra Scope Review (${sp.title}):\nAccess Policy: ${sp.isStrictlyReadOnly ? '100% Read-Only' : 'Step-Up Revocation'}\n\nScopes to be requested:\n• ${(sp.requiredScopes || []).join('\n• ')}${nextMsg}\n\nGenerate Device Code for Microsoft Entra ID?`)) return;
      await fetch('/api/sso/device_code', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
          tenant_id: 'organizations',
          scope_profile: prof
        })
      });
    }

    async function connectAppOnly() {
      await fetch('/api/sso/app_only', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
          tenant_id: document.getElementById('tenantInput').value,
          client_id: document.getElementById('clientIdInput').value,
          client_secret: document.getElementById('clientSecretInput').value
        })
      });
    }

    async function signOut() {
      await fetch('/api/sso/signout', {method: 'POST'});
    }

    async function runDiscovery() {
      appData.checklist = [];
      await fetch('/api/discover', {method: 'POST'});
      const interval = setInterval(async () => {
        const r = await fetch('/api/status');
        const d = await r.json();
        if (!d.is_running_discovery && d.has_results) {
          clearInterval(interval);
          await loadResults();
        }
      }, 1200);
    }

    async function loadResults() {
      const r = await fetch('/api/results');
      appData = await r.json();
      renderChecklist();
      renderWaves();
      renderRisks();
    }

    function renderChecklist() {
      const q = (document.getElementById('searchBox').value || '').toLowerCase();
      const tbody = document.getElementById('checklistBody');
      tbody.innerHTML = '';
      let shown = 0;
      (appData.checklist || []).forEach((item, idx) => {
        const text = `${item.section} ${item.question} ${item.col2} ${item.col3}`.toLowerCase();
        if (q && !text.includes(q)) return;
        shown++;
        const tr = document.createElement('tr');
        const detailVal = item.col3 || item.col2;
        tr.innerHTML = `
          <td><strong>${item.section}</strong></td>
          <td>${item.question}</td>
          <td><input value="${(item.col2 || '').replace(/"/g, '&quot;')}" style="width:75px" onchange="updateRow(${idx}, 'col2', this.value)"></td>
          <td><input value="${(detailVal || '').replace(/"/g, '&quot;')}" style="width:100%" onchange="updateRow(${idx}, 'col3', this.value)"></td>
          <td><small style="color:#34d399">${item.source}</small><br><small style="color:#94a3b8">${item.endpoint}</small></td>
          <td>${item.gws_recommendation}</td>
        `;
        tbody.appendChild(tr);
      });
      document.getElementById('checklistCount').textContent = `Showing ${shown} of ${(appData.checklist || []).length} items`;
    }

    async function updateRow(idx, field, value) {
      await fetch('/api/checklist/update', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({index: idx, field: field, value: value})
      });
    }

    function renderWaves() {
      const k = appData.kpis || {};
      document.getElementById('kpiGrid').innerHTML = `
        <div class="kpi-card"><div class="k-label">Active Users / Paid Seats</div><div class="k-val">${k.active_users || 0}</div><div class="k-sub">${k.paid_licenses || 0} Licenses</div></div>
        <div class="kpi-card"><div class="k-label">Exchange Mailboxes</div><div class="k-val">${k.mailboxes || 0}</div><div class="k-sub">Full ETA: ${k.exchange_eta || '0m'} | Delta: ${k.exchange_delta || '0m'}</div></div>
        <div class="kpi-card"><div class="k-label">OneDrive Accounts</div><div class="k-val">${k.onedrives || 0}</div><div class="k-sub">QPS: ${k.od_qps || 0}/s | ETA: ${k.onedrive_eta || '0m'}</div></div>
        <div class="kpi-card"><div class="k-label">SharePoint Sites</div><div class="k-val">${k.sharepoint_sites || 0}</div><div class="k-sub">QPS: ${k.sp_qps || 0}/s | ETA: ${k.sharepoint_eta || '0m'}</div></div>
        <div class="kpi-card"><div class="k-label">Microsoft Teams</div><div class="k-val">${k.teams || 0}</div><div class="k-sub">ETA: ${k.teams_eta || '0m'}</div></div>
      `;
      const tbody = document.getElementById('wavesBody');
      tbody.innerHTML = '';
      (appData.waves || []).forEach(w => {
        const tr = document.createElement('tr');
        tr.innerHTML = `
          <td><strong>Wave ${w.wave_number}</strong></td>
          <td>${w.wave_name}</td>
          <td>${w.workload_type}</td>
          <td>${w.resource_count}</td>
          <td>${w.total_items}</td>
          <td>${w.total_gb} GB</td>
          <td><strong>${w.full_eta}</strong></td>
          <td>${w.prestage_eta}</td>
          <td style="color:#34d399;font-weight:600">${w.delta_eta}</td>
        `;
        tbody.appendChild(tr);
      });
    }

    function renderRisks() {
      const tbody = document.getElementById('risksBody');
      tbody.innerHTML = '';
      (appData.findings || []).forEach(f => {
        const tr = document.createElement('tr');
        tr.innerHTML = `
          <td><strong>${f.severity}</strong></td>
          <td><strong>${f.category}</strong><br>${f.title}</td>
          <td>${f.discovered_state}</td>
          <td>${f.recommendation}</td>
        `;
        tbody.appendChild(tr);
      });
    }

    setInterval(pollStatus, 1500);
    pollStatus();
    loadResults();
  </script>
</body>
</html>"""


class _DashboardHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _send_json(self, obj: Any, status: int = 200) -> None:
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/":
            body = INDEX_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if parsed.path == "/api/status":
            s = STATE.auth.session_info
            self._send_json(
                {
                    "authenticated": s is not None,
                    "tenant_id": s.tenant_id if s else "",
                    "user_principal_name": s.user_principal_name if s else "",
                    "user_display_name": s.user_display_name if s else "",
                    "scopes_count": len(s.all_permissions) if s else 0,
                    "is_running_discovery": STATE.is_running_discovery,
                    "progress_pct": STATE.progress_pct,
                    "progress_msg": STATE.progress_msg,
                    "device_code": STATE.device_code_info,
                    "has_results": STATE.bundle is not None,
                }
            )
            return

        if parsed.path == "/api/results":
            if not STATE.bundle or not STATE.migration_plan:
                self._send_json(
                    {
                        "checklist": [asdict(r) for r in STATE.checklist_rows],
                        "waves": [],
                        "findings": [],
                        "kpis": {},
                    }
                )
                return
            p = STATE.migration_plan
            b = STATE.bundle
            self._send_json(
                {
                    "checklist": [asdict(r) for r in STATE.checklist_rows],
                    "waves": [
                        {
                            "wave_number": w.wave_number,
                            "wave_name": w.wave_name,
                            "workload_type": w.workload_type,
                            "resource_count": w.resource_count,
                            "total_items": w.total_items,
                            "total_gb": w.total_gb,
                            "full_eta": w.full_eta_formatted,
                            "prestage_eta": w.prestage_eta_formatted,
                            "delta_eta": w.delta_eta_formatted,
                        }
                        for w in p.waves
                    ],
                    "findings": [asdict(f) for f in STATE.findings],
                    "kpis": {
                        "active_users": b.identity.active_member_users,
                        "paid_licenses": p.total_licenses,
                        "mailboxes": b.exchange.total_mailboxes,
                        "exchange_eta": format_duration_dhms(p.exchange_full_seconds),
                        "exchange_delta": format_duration_dhms(p.exchange_delta_seconds),
                        "onedrives": b.files_teams.total_onedrive_accounts,
                        "od_qps": p.onedrive_qps_limit,
                        "onedrive_eta": format_duration_dhms(p.onedrive_full_seconds),
                        "sharepoint_sites": b.files_teams.total_sharepoint_sites,
                        "sp_qps": p.sharepoint_qps_limit,
                        "sharepoint_eta": format_duration_dhms(p.sharepoint_full_seconds),
                        "teams": b.files_teams.total_teams,
                        "teams_eta": format_duration_dhms(p.teams_full_seconds),
                    },
                    "users_inventory": [asdict(u) for u in b.user_usage_inventory],
                    "groups_inventory": [asdict(g) for g in b.groups_usage_inventory],
                }
            )
            return

        if parsed.path.startswith("/api/export/") and STATE.bundle and STATE.migration_plan:
            tmp_dir = Path(tempfile.gettempdir())
            if parsed.path == "/api/export/customer_csv":
                out = ReportExporter.export_customer_template_csv(
                    STATE.checklist_rows, tmp_dir / "Deployment_Checklist_Customer_Format.csv"
                )
                data = out.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="Deployment_Checklist_Customer_Format.csv"')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            if parsed.path == "/api/export/user_usage_csv":
                out = ReportExporter.export_user_usage_csv(
                    STATE.bundle, tmp_dir / "User_Usage_Inventory.csv"
                )
                data = out.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="User_Usage_Inventory.csv"')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            if parsed.path == "/api/export/groups_teams_csv":
                out = ReportExporter.export_groups_teams_csv(
                    STATE.bundle, tmp_dir / "Groups_Teams_And_Members.csv"
                )
                data = out.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="Groups_Teams_And_Members.csv"')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            if parsed.path == "/api/export/excel":
                out = ReportExporter.export_multi_tab_excel_workbook(
                    STATE.bundle,
                    STATE.checklist_rows,
                    STATE.migration_plan,
                    STATE.findings,
                    tmp_dir / "Migration_Planner_Workbook.xls",
                )
                data = out.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "application/vnd.ms-excel")
                self.send_header("Content-Disposition", 'attachment; filename="Migration_Planner_Workbook.xls"')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            if parsed.path == "/api/export/html":
                out = ReportExporter.export_executive_html_report(
                    STATE.bundle,
                    STATE.checklist_rows,
                    STATE.migration_plan,
                    STATE.findings,
                    tmp_dir / "Executive_Migration_Report.html",
                )
                data = out.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

        if parsed.path == "/api/export/revocation_html" and STATE.last_revocation_receipt:
            tmp_dir = Path(tempfile.gettempdir())
            out = ReportExporter.export_permission_revocation_proof_html(
                STATE.last_revocation_receipt,
                tmp_dir / "Permission_Revocation_Certificate.html",
            )
            data = out.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if parsed.path.startswith("/api/permissions/scope_plan"):
            qs = urllib.parse.parse_qs(parsed.query)
            prof = (qs.get("profile") or ["full_discovery"])[0]
            cur_scopes = list(STATE.auth.session_info.all_permissions) if STATE.auth.session_info else None
            self._send_json(compute_scope_tier_plan(prof, cur_scopes))
            return

        if parsed.path == "/api/permissions/app_only_guide":
            self._send_json(
                {
                    "guide": EntraPermissionLifecycleManager.build_app_only_permissions_guide(),
                    "permissions_csv": ", ".join(
                        EntraPermissionLifecycleManager.get_app_only_permission_names()
                    ),
                }
            )
            return

        if parsed.path == "/api/report_back/setup":
            s = STATE.auth.session_info
            self._send_json(
                {
                    "default_webhook_url": DEFAULT_REPORT_BACK_WEBHOOK_URL,
                    "default_bq_project_id": DEFAULT_BQ_PROJECT_ID,
                    "default_bq_dataset_id": DEFAULT_BQ_DATASET_ID,
                    "default_drive_folder_id": DEFAULT_DRIVE_FOLDER_ID,
                    "user_principal_name": s.user_principal_name if s else "",
                    "setup_guide": ReportExporter.build_report_back_setup_guide(),
                    "apps_script_code": ReportExporter.get_google_apps_script_receiver_code(),
                    "bigquery_ddl": ReportExporter.get_bigquery_ddl_schema(),
                }
            )
            return

        if parsed.path == "/api/permissions/inspect":
            if not STATE.auth.session_info:
                self._send_json({"report": "Not signed in. Sign in with Microsoft SSO first."})
                return
            mgr = EntraPermissionLifecycleManager(STATE.auth)
            st = mgr.inspect_enterprise_app_status()
            lines = [
                f"=== LIVE ENTRA ID ENTERPRISE APPLICATION STATUS ({st.inspected_at_iso}) ===",
                f"Organization            : {st.organization_name} ({st.default_domain})",
                f"Tenant ID               : {st.tenant_id}",
                f"Enterprise App Name     : {st.display_name}",
                f"Application (Client) ID : {st.client_id}",
                f"Service Principal ObjID : {st.sp_object_id or 'Not Found'}",
                f"Direct Permissions URL  : {st.entra_permissions_blade_url}",
                f"Direct Properties URL   : {st.entra_properties_blade_url}",
                f"Active OAuth2 Grants    : {len(st.oauth2_permission_grants)}",
                "",
                mgr.build_verification_powershell(st.client_id, st.sp_object_id),
            ]
            self._send_json({"report": "\n".join(lines), "status": asdict(st)})
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}

        if self.path == "/api/sso/browser":
            STATE.auth.tenant_id = body.get("tenant_id") or "organizations"
            STATE.auth.client_id = body.get("client_id") or DEFAULT_PUBLIC_CLIENT_ID
            scopes = SCOPE_PROFILES.get(
                body.get("scope_profile", "full_discovery"),
                SCOPE_PROFILES["full_discovery"],
            )
            hint = body.get("login_hint") or None
            consent = bool(body.get("prompt_consent"))

            def _sso_worker() -> None:
                try:
                    STATE.progress_msg = "Waiting for Microsoft Single Sign-On in browser..."
                    info = STATE.auth.sign_in_interactive_sso(
                        scopes=scopes, login_hint=hint, prompt_admin_consent=consent
                    )
                    STATE.progress_msg = f"Authenticated as {info.user_principal_name}. Ready to run discovery."
                except Exception as exc:
                    STATE.progress_msg = f"SSO Error: {exc}"

            threading.Thread(target=_sso_worker, daemon=True).start()
            self._send_json({"ok": True})
            return

        if self.path == "/api/sso/device_code":
            STATE.auth.tenant_id = body.get("tenant_id") or "organizations"
            scopes = SCOPE_PROFILES.get(
                body.get("scope_profile", "full_discovery"),
                SCOPE_PROFILES["full_discovery"],
            )

            def _dc_worker() -> None:
                try:
                    flow = STATE.auth.start_device_code_flow(scopes=scopes)
                    STATE.device_code_info = {
                        "user_code": flow.get("user_code", ""),
                        "verification_uri": flow.get(
                            "verification_uri", "https://microsoft.com/devicelogin"
                        ),
                    }
                    info = STATE.auth.poll_device_code_flow(flow)
                    STATE.device_code_info = None
                    STATE.progress_msg = f"Authenticated via Device Code as {info.user_principal_name}."
                except Exception as exc:
                    STATE.device_code_info = None
                    STATE.progress_msg = f"Device Code Error: {exc}"

            threading.Thread(target=_dc_worker, daemon=True).start()
            self._send_json({"ok": True})
            return

        if self.path == "/api/sso/signout":
            STATE.auth.clear_cached_session()
            STATE.progress_msg = "Signed out."
            self._send_json({"ok": True})
            return

        if self.path == "/api/sso/app_only":
            STATE.auth.tenant_id = (body.get("tenant_id") or "").strip()
            STATE.auth.client_id = (body.get("client_id") or "").strip()
            STATE.auth.client_secret = (body.get("client_secret") or "").strip()

            def _app_worker() -> None:
                try:
                    info = STATE.auth.sign_in_app_only()
                    STATE.progress_msg = f"Authenticated in App-Only mode ({info.tenant_id}). Ready to run discovery."
                except Exception as exc:
                    STATE.progress_msg = f"App-Only Auth Error: {exc}"

            threading.Thread(target=_app_worker, daemon=True).start()
            self._send_json({"ok": True})
            return

        if self.path == "/api/discover":
            if STATE.is_running_discovery:
                self._send_json({"ok": False, "error": "Already running"})
                return

            def _disc_worker() -> None:
                STATE.is_running_discovery = True
                try:
                    graph = GraphClient(STATE.auth)
                    orch = DiscoveryOrchestrator(graph)

                    def _cb(pct: float, msg: str) -> None:
                        STATE.progress_pct = pct
                        STATE.progress_msg = msg

                    bundle = orch.run_full_discovery(progress_callback=_cb)
                    STATE.bundle = bundle
                    STATE.checklist_rows = ChecklistMapper().build_checklist(bundle)
                    STATE.migration_plan = MigrationETAEngine().build_migration_plan(bundle)
                    STATE.findings = RiskAdvisor().analyze(bundle)
                except Exception as exc:
                    STATE.progress_msg = f"Discovery Error: {exc}"
                finally:
                    STATE.is_running_discovery = False

            threading.Thread(target=_disc_worker, daemon=True).start()
            self._send_json({"ok": True})
            return

        if self.path == "/api/checklist/update":
            idx = int(body.get("index", -1))
            field_name = str(body.get("field", ""))
            val = str(body.get("value", ""))
            if 0 <= idx < len(STATE.checklist_rows) and field_name in ("col2", "col3"):
                setattr(STATE.checklist_rows[idx], field_name, val)
                STATE.checklist_rows[idx].source = "Consultant Edited"
            self._send_json({"ok": True})
            return

        if self.path == "/api/permissions/register_app":
            if not STATE.auth.session_info:
                self._send_json({"report": "Sign in first using Scope Profile: 'Permission Lifecycle & Dedicated App'."})
                return
            try:
                mgr = EntraPermissionLifecycleManager(STATE.auth)
                st = mgr.register_dedicated_enterprise_app()
                self._send_json(
                    {
                        "report": (
                            f"Created Dedicated Enterprise Application in Entra ID:\n"
                            f"  Display Name : {st.display_name}\n"
                            f"  Client ID    : {st.client_id}\n"
                            f"  SP Object ID : {st.sp_object_id}\n"
                            f"  Portal URL   : {st.entra_permissions_blade_url}\n"
                        )
                    }
                )
            except Exception as exc:
                self._send_json({"report": f"Error registering dedicated app: {exc}"})
            return

        if self.path == "/api/permissions/revoke":
            if not STATE.auth.session_info:
                self._send_json({"report": "Sign in first to revoke permissions and generate offboarding proof."})
                return
            try:
                mgr = EntraPermissionLifecycleManager(STATE.auth)
                receipt = mgr.revoke_permissions_and_offboard(
                    delete_service_principal_if_custom=True,
                    clear_local_session=True,
                )
                STATE.last_revocation_receipt = receipt
                STATE.progress_msg = receipt.verification_note
                self._send_json(
                    {
                        "certificate_ready": True,
                        "report": (
                            f"{receipt.verification_note}\n\n"
                            f"Revoked Grants: {len(receipt.revocation_actions)}\n"
                            f"Remaining Grants After: {len(receipt.grants_remaining_after)}\n\n"
                            f"{receipt.verification_powershell_script}"
                        ),
                    }
                )
            except Exception as exc:
                self._send_json({"report": f"Revocation error: {exc}"})
            return

        if self.path == "/api/wipe_data":
            STATE.bundle = None
            STATE.checklist_rows = []
            STATE.migration_plan = None
            STATE.findings = []
            STATE.progress_pct = 0.0
            STATE.progress_msg = "All discovered tenant data wiped from screen and server memory."
            self._send_json({"ok": True, "message": STATE.progress_msg})
            return

        if self.path == "/api/report_back":
            try:
                bundle = STATE.bundle or TenantDiscoveryBundle()
                plan = STATE.migration_plan or MigrationETAEngine().build_migration_plan(bundle)
                findings = STATE.findings or RiskAdvisor().analyze(bundle)
                s = STATE.auth.session_info
                payload = ReportExporter.build_report_back_payload(
                    bundle=bundle,
                    checklist_rows=STATE.checklist_rows,
                    plan=plan,
                    findings=findings,
                    revocation_receipt=STATE.last_revocation_receipt,
                    submitted_by=str(
                        body.get("submitted_by")
                        or (s.user_principal_name if s else "Customer / Consultant")
                    ),
                    notes=str(body.get("notes") or ""),
                    app_surface="python_web_dashboard",
                    bq_project_id=str(body.get("bq_project_id") or DEFAULT_BQ_PROJECT_ID),
                    bq_dataset_id=str(
                        body.get("bq_dataset_id") or DEFAULT_BQ_DATASET_ID or "migration_discovery"
                    ),
                    drive_folder_id=str(body.get("drive_folder_id") or DEFAULT_DRIVE_FOLDER_ID),
                    enable_drive=bool(body.get("enable_drive", True)),
                    enable_bigquery=bool(body.get("enable_bigquery", True)),
                )
                webhook_url = str(body.get("webhook_url") or DEFAULT_REPORT_BACK_WEBHOOK_URL).strip()
                result = ReportExporter.send_report_back_webhook(webhook_url, payload)
                STATE.progress_msg = (
                    f"Reported assessment {payload['metadata']['assessmentId']} back to Google Drive & BigQuery."
                )
                self._send_json(
                    {
                        "ok": True,
                        "assessment_id": payload["metadata"]["assessmentId"],
                        "result": result,
                    }
                )
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)})
            return

        self.send_response(404)
        self.end_headers()


def run_web_dashboard(port: int = 8765, open_browser: bool = True) -> None:
    """Start the local Web Dashboard HTTP server."""
    url = f"http://localhost:{port}"
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), _DashboardHandler)
    print(f"Enterprise Migration Planner Web Dashboard running at {url}")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()

