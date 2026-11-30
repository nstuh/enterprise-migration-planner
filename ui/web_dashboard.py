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
)
from exporters.report_exporter import ReportExporter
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
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Enterprise Automated Discovery & Google Workspace Migration Planner</title>
  <style>
    :root {
      --bg: #0f172a; --card: #1e293b; --border: #334155;
      --text: #f8fafc; --muted: #94a3b8; --primary: #2563eb;
      --green: #10b981; --amber: #f59e0b; --red: #ef4444;
    }
    * { box-sizing: border-box; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg); color: var(--text); margin: 0; padding: 20px 28px;
    }
    .topbar {
      background: var(--card); border: 1px solid var(--border);
      border-radius: 12px; padding: 18px 22px; margin-bottom: 16px;
    }
    .topbar-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; }
    .topbar-header h1 { font-size: 20px; margin: 0; }
    .badge-status {
      padding: 6px 12px; border-radius: 20px; font-size: 13px; font-weight: 600;
      background: #334155; color: #cbd5e1;
    }
    .badge-status.connected { background: rgba(16,185,129,0.18); color: #34d399; border: 1px solid #059669; }
    .mode-switch {
      display: inline-flex; background: #0f172a; border: 1px solid var(--border);
      border-radius: 8px; padding: 3px; gap: 4px;
    }
    .mode-btn {
      background: transparent; color: var(--muted); border: none;
      padding: 6px 14px; border-radius: 6px; font-size: 13px; font-weight: 600; cursor: pointer;
    }
    .mode-btn.active { background: var(--primary); color: #fff; }
    .controls-row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
    input, select {
      background: #0f172a; border: 1px solid var(--border); color: var(--text);
      padding: 8px 12px; border-radius: 6px; font-size: 13px;
    }
    button {
      background: var(--primary); color: #fff; border: none;
      padding: 9px 16px; border-radius: 6px; font-size: 13px; font-weight: 600;
      cursor: pointer; transition: opacity 0.15s;
    }
    button:hover { opacity: 0.92; }
    button.teal { background: #0f766e; }
    button.green { background: #059669; font-size: 14px; padding: 10px 20px; }
    button.indigo { background: #4f46e5; }
    button.gray { background: #475569; }
    .progress-box {
      background: var(--card); border: 1px solid var(--border);
      border-radius: 10px; padding: 14px 20px; margin-bottom: 16px;
      display: flex; align-items: center; gap: 16px;
    }
    .progress-bar-outer {
      flex: 1; height: 10px; background: #0f172a; border-radius: 6px; overflow: hidden;
    }
    .progress-bar-inner { height: 100%; background: var(--green); width: 0%; transition: width 0.3s; }
    .tabs { display: flex; gap: 8px; margin-bottom: 14px; }
    .tab-btn {
      background: var(--card); border: 1px solid var(--border); color: var(--muted);
      padding: 10px 18px; border-radius: 8px; cursor: pointer; font-weight: 600;
    }
    .tab-btn.active { background: var(--primary); color: #fff; border-color: var(--primary); }
    .panel { display: none; background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 20px; }
    .panel.active { display: block; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 10px; }
    th { background: #0f172a; color: #94a3b8; text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); }
    td { padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; line-height: 1.45; }
    .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin-bottom: 18px; }
    .kpi-card { background: #0f172a; border: 1px solid var(--border); border-radius: 8px; padding: 14px 16px; }
    .kpi-card .k-label { font-size: 11px; text-transform: uppercase; color: var(--muted); }
    .kpi-card .k-val { font-size: 22px; font-weight: 700; margin-top: 4px; }
    .kpi-card .k-sub { font-size: 12px; color: #34d399; margin-top: 3px; }
    .device-banner {
      display: none; background: rgba(15,118,110,0.25); border: 1px solid #14b8a6;
      padding: 12px 18px; border-radius: 8px; margin-top: 12px; font-size: 14px;
    }
  </style>
</head>
<body>
  <div class="topbar">
    <div class="topbar-header">
      <div style="display:flex;align-items:center;gap:18px;flex-wrap:wrap;">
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
      <label>Permission Scope:
        <select id="scopeSelect">
          <option value="full_discovery">Full Discovery + Self-Revoke (Recommended)</option>
          <option value="core_least_privilege">Core Least Privilege</option>
          <option value="permission_lifecycle">Permission Lifecycle &amp; Dedicated App</option>
          <option value="minimal_bootstrap">Minimal Bootstrap</option>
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
    <button class="indigo" onclick="window.location='/api/export/excel'">⬇ Multi-Tab Excel (.xls)</button>
    <button class="indigo" onclick="window.open('/api/export/html', '_blank')">⬇ Executive Report</button>
    <button style="background:#dc2626" onclick="revokePermissionsAndProof()">🛡 Revoke Permissions & Proof</button>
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

    async function revokePermissionsAndProof() {
      if (!confirm('Revoke all OAuth2 permission grants in the tenant, clear the local session cache, and generate the Client Permission Revocation Certificate?')) return;
      const r = await fetch('/api/permissions/revoke', {method: 'POST'});
      const d = await r.json();
      document.getElementById('offboardingPre').textContent = d.report || JSON.stringify(d, null, 2);
      if (d.certificate_ready) {
        window.open('/api/export/revocation_html', '_blank');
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
      await fetch('/api/sso/browser', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
          tenant_id: 'organizations',
          login_hint: '',
          scope_profile: document.getElementById('scopeSelect').value,
          prompt_consent: document.getElementById('consentChk').checked
        })
      });
    }

    async function startDeviceCodeSSO() {
      await fetch('/api/sso/device_code', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
          tenant_id: 'organizations',
          scope_profile: document.getElementById('scopeSelect').value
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

