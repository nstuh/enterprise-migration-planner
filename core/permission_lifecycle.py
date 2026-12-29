"""Microsoft Entra ID Enterprise Application & Permission Lifecycle Manager.

Solves two critical enterprise & consulting requirements:
1. Why doesn't the app show up under 'Enterprise applications' in Entra by default?
   - By default, zero-setup SSO uses Microsoft's pre-registered 'Microsoft Graph Command Line Tools'
     public client (`14d82eec-204b-4c2f-b7e8-296a70dab67e`), which is named after Microsoft's CLI
     and often lacks the `WindowsAzureActiveDirectoryIntegratedApp` tag that the Entra Portal filters on
     by default.
   - This module can:
     (a) Inspect the exact Service Principal & active `oauth2PermissionGrants` in the tenant and
         provide direct 1-click deep-links to its Entra Admin Center Permissions & Properties blades.
     (b) Tag the Service Principal with `WindowsAzureActiveDirectoryIntegratedApp` or provision a
         dedicated, clearly named Enterprise Application (`Enterprise Migration Planner (Read-Only Discovery)`)
         so it is immediately visible in the tenant's Enterprise Applications list.
2. How do I cleanly remove all permissions for a restart, or prove to a client CISO that we no longer
   have permissions after finishing an engagement?
   - Enumerates all `oauth2PermissionGrants` (Admin & User consent scopes) and `appRoleAssignments`.
   - Executes `DELETE /v1.0/oauth2PermissionGrants/{id}` (and optionally `DELETE /v1.0/servicePrincipals/{id}`)
     while capturing Microsoft Graph's immutable `request-id` (Audit Log Correlation ID) and timestamp.
   - Performs a post-revocation verification query confirming `0` remaining permission grants.
   - Destroys the local `~/.enterprise_migration_planner_session.json` token cache.
   - Generates an auditor-ready HTML & JSON "Client Permission Revocation & Offboarding Certificate"
     with PowerShell/Graph verification commands and Entra Audit Log correlation IDs.
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

from core.graph_client import GRAPH_BASE_URL, GraphClient
from core.sso_auth import (
    DEFAULT_PUBLIC_CLIENT_ID,
    SESSION_CACHE_PATH,
    EntraAuthManager,
)


CUSTOM_APP_CONFIG_PATH = Path.home() / ".enterprise_migration_planner_app.json"

# Complete list of Microsoft Graph Application Permissions (App-Only / Client Secret mode)
# required for 100% automated tenant discovery across all 4 collector modules.
APP_ONLY_REQUIRED_PERMISSIONS: List[Dict[str, str]] = [
    # Core Identity, Licensing, Domains, SSO Apps & Security Policies
    {
        "permission": "Organization.Read.All",
        "type": "Application",
        "category": "Core Identity & Tenant",
        "purpose": "Read tenant profile, verified domains, and On-Premises AD Connect sync status (/organization)",
    },
    {
        "permission": "Domain.Read.All",
        "type": "Application",
        "category": "Core Identity & Tenant",
        "purpose": "Read verified & federated domain configurations for DNS/mailflow inspection (/domains)",
    },
    {
        "permission": "User.Read.All",
        "type": "Application",
        "category": "Core Identity & Tenant",
        "purpose": "Enumerate all user profiles, UPN domains, licensing state, and account status (/users)",
    },
    {
        "permission": "Group.Read.All",
        "type": "Application",
        "category": "Core Identity & Tenant",
        "purpose": "Enumerate M365 Unified Groups, Distribution Lists, Security & Dynamic Groups (/groups)",
    },
    {
        "permission": "GroupMember.Read.All",
        "type": "Application",
        "category": "Core Identity & Tenant",
        "purpose": "Read full member and owner UPN lists across all M365 Groups, Teams, and Distribution Lists (/groups/{id}/members)",
    },
    {
        "permission": "Directory.Read.All",
        "type": "Application",
        "category": "Core Identity & Tenant",
        "purpose": "Read Subscribed License SKUs, Directory Roles, Group Memberships, and Devices (/subscribedSkus, /directoryRoles)",
    },
    {
        "permission": "Application.Read.All",
        "type": "Application",
        "category": "SSO & Enterprise Apps",
        "purpose": "Inventory SAML/OIDC Enterprise Applications, VPN/VDI integrations, and OAuth2 grants (/servicePrincipals, /applications)",
    },
    {
        "permission": "RoleManagement.Read.Directory",
        "type": "Application",
        "category": "Security & Governance",
        "purpose": "Identify Global Admins and privileged directory role assignments (/directoryRoles)",
    },
    {
        "permission": "Policy.Read.All",
        "type": "Application",
        "category": "Security & Governance",
        "purpose": "Read Conditional Access policies, Named IP Locations, and Auth Methods policy (/identity/conditionalAccess/*)",
    },
    {
        "permission": "AuditLog.Read.All",
        "type": "Application",
        "category": "Security & Governance",
        "purpose": "Read MFA & Passwordless registration telemetry (/reports/authenticationMethods/userRegistrationDetails)",
    },
    # Exchange, OneDrive, SharePoint & Teams Usage Reports + Resources
    {
        "permission": "Reports.Read.All",
        "type": "Application",
        "category": "Exchange, OneDrive & SharePoint Sizing",
        "purpose": "Read mailbox storage/item counts, OneDrive/SharePoint GB & file counts, and email client apps (/reports/get*)",
    },
    {
        "permission": "Place.Read.All",
        "type": "Application",
        "category": "Exchange Resources",
        "purpose": "Discover Exchange Online Meeting Rooms & Equipment calendars (/places/microsoft.graph.room)",
    },
    # Extended SharePoint, Teams, Intune & Purview Collectors
    {
        "permission": "Sites.Read.All",
        "type": "Application",
        "category": "SharePoint & OneDrive",
        "purpose": "Enumerate SharePoint Online sites and document library storage quotas (/sites)",
    },
    {
        "permission": "Team.ReadBasic.All",
        "type": "Application",
        "category": "Microsoft Teams",
        "purpose": "Enumerate all Microsoft Teams workspaces (/teams)",
    },
    {
        "permission": "Channel.ReadBasic.All",
        "type": "Application",
        "category": "Microsoft Teams",
        "purpose": "Count Standard, Private, and Shared channels per Team (/teams/{id}/channels)",
    },
    {
        "permission": "TeamsAppInstallation.ReadForTeam.All",
        "type": "Application",
        "category": "Microsoft Teams",
        "purpose": "Inventory 3rd-party Teams apps & bots installed across Teams (/teams/{id}/installedApps)",
    },
    {
        "permission": "DeviceManagementManagedDevices.Read.All",
        "type": "Application",
        "category": "Intune & Endpoint Management",
        "purpose": "Count Intune MDM managed devices by OS platform (/deviceManagement/managedDevices)",
    },
    {
        "permission": "DeviceManagementConfiguration.Read.All",
        "type": "Application",
        "category": "Intune & Endpoint Management",
        "purpose": "Read Intune Device Compliance policies & Configuration profiles (/deviceManagement/deviceCompliancePolicies)",
    },
    {
        "permission": "InformationProtectionPolicy.Read.All",
        "type": "Application",
        "category": "Compliance & Purview",
        "purpose": "Read Microsoft Purview Information Protection Sensitivity Labels (/security/informationProtection/sensitivityLabels)",
    },
]


@dataclass
class EntraServicePrincipalStatus:
    """Live status of the Enterprise Application (Service Principal) and its permissions in Entra ID."""

    inspected_at_iso: str = ""
    tenant_id: str = ""
    organization_name: str = ""
    default_domain: str = ""
    client_id: str = ""
    sp_object_id: str = ""
    app_object_id: str = ""
    display_name: str = ""
    service_principal_type: str = ""
    account_enabled: bool = True
    is_shared_microsoft_cli: bool = False
    has_enterprise_app_gallery_tag: bool = False
    tags: List[str] = field(default_factory=list)
    oauth2_permission_grants: List[Dict[str, Any]] = field(default_factory=list)
    app_role_assignments: List[Dict[str, Any]] = field(default_factory=list)
    grants_query_ok: bool = True
    grants_query_error: str = ""
    entra_permissions_blade_url: str = ""
    entra_properties_blade_url: str = ""
    entra_enterprise_apps_list_url: str = (
        "https://entra.microsoft.com/#view/Microsoft_AAD_IAM/StartboardApplicationsMenuBlade/~/AppAppsPreview"
    )
    entra_audit_logs_url: str = (
        "https://entra.microsoft.com/#view/Microsoft_AAD_IAM/AuditLogList.ReactView"
    )

    @property
    def total_active_grants(self) -> int:
        return len(self.oauth2_permission_grants) + len(self.app_role_assignments)

    @property
    def all_granted_scopes_list(self) -> List[str]:
        scopes: List[str] = []
        for g in self.oauth2_permission_grants:
            for s in str(g.get("scope") or "").split():
                if s and s not in scopes:
                    scopes.append(s)
        return scopes


@dataclass
class RevocationActionRecord:
    """Audit record for a single Graph API permission revocation or deletion call."""

    action_type: str  # e.g. "Revoke OAuth2 Permission Grant", "Delete Service Principal"
    target_id: str
    endpoint: str
    consent_type: str
    scopes_or_role: str
    http_status: int
    succeeded: bool
    graph_request_id: str
    timestamp_iso: str
    detail: str = ""


@dataclass
class PermissionRevocationReceipt:
    """Cryptographic/Audit proof receipt of tenant permission revocation and offboarding."""

    revoked_at_iso: str = ""
    tenant_id: str = ""
    organization_name: str = ""
    default_domain: str = ""
    admin_upn: str = ""
    client_id: str = ""
    sp_object_id: str = ""
    app_object_id: str = ""
    app_display_name: str = ""
    is_shared_microsoft_cli: bool = False

    grants_found_before: List[Dict[str, Any]] = field(default_factory=list)
    app_roles_found_before: List[Dict[str, Any]] = field(default_factory=list)
    revocation_actions: List[RevocationActionRecord] = field(default_factory=list)

    service_principal_deleted: bool = False
    application_deleted: bool = False
    local_cache_cleared: bool = False

    grants_remaining_after: List[Dict[str, Any]] = field(default_factory=list)
    app_roles_remaining_after: List[Dict[str, Any]] = field(default_factory=list)
    verified_zero_permissions: bool = False
    verification_note: str = ""

    entra_permissions_blade_url: str = ""
    entra_properties_blade_url: str = ""
    entra_audit_logs_url: str = (
        "https://entra.microsoft.com/#view/Microsoft_AAD_IAM/AuditLogList.ReactView"
    )
    verification_powershell_script: str = ""
    verification_graph_explorer_url: str = ""


class EntraPermissionLifecycleManager:
    """Manages Enterprise App visibility, dedicated App registration, and verifiable permission revocation."""

    def __init__(self, auth_manager: EntraAuthManager) -> None:
        self.auth_manager = auth_manager
        self.graph = GraphClient(auth_manager)

    @staticmethod
    def build_entra_blade_urls(sp_object_id: str, client_id: str) -> tuple[str, str]:
        """Return (permissions_blade_url, properties_blade_url) for the Microsoft Entra Admin Center."""
        if not sp_object_id or not client_id:
            default_url = "https://entra.microsoft.com/#view/Microsoft_AAD_IAM/StartboardApplicationsMenuBlade/~/AppAppsPreview"
            return default_url, default_url

        base = (
            "https://entra.microsoft.com/#view/Microsoft_AAD_IAM/ManagedAppMenuBlade"
        )
        suffix = (
            f"objectId/{sp_object_id}/appId/{client_id}"
            "/preferredSingleSignOnMode~/null/servicePrincipalType/Application"
        )
        return f"{base}/~/Permissions/{suffix}", f"{base}/~/Properties/{suffix}"

    @staticmethod
    def get_app_only_permission_names() -> List[str]:
        """Return the flat list of all 18 Microsoft Graph Application permission names."""
        return [item["permission"] for item in APP_ONLY_REQUIRED_PERMISSIONS]

    @staticmethod
    def build_app_only_permissions_guide() -> str:
        """Build a comprehensive, copy-pasteable setup & permissions guide for App-Only (Client ID & Secret) mode."""
        perm_names = [item["permission"] for item in APP_ONLY_REQUIRED_PERMISSIONS]
        lines: List[str] = [
            "=== APP-ONLY (CLIENT ID & SECRET) SETUP & REQUIRED MICROSOFT GRAPH PERMISSIONS ===",
            "",
            "Why use App-Only (Client ID & Secret) Mode?",
            "• Authenticates server-to-server as an Entra Service Principal (bypasses User/Device Conditional Access",
            "  Error 53003 blocks on unmanaged Macs or blocked Device Code flows).",
            "• Creates a dedicated Enterprise Application under your own name in the customer's tenant.",
            "• Instant 1-click offboarding: Deleting the App Registration in Entra immediately revokes all access.",
            "",
            "---------------------------------------------------------------------------------------------------",
            "STEP 1: CREATE THE APP REGISTRATION IN MICROSOFT ENTRA ADMIN CENTER",
            "---------------------------------------------------------------------------------------------------",
            "1. Open https://entra.microsoft.com -> Identity -> Applications -> App registrations -> [+ New registration]",
            "2. Name: Enterprise Migration Planner (Read-Only Assessment)",
            "3. Supported account types: Accounts in this organizational directory only (Single tenant)",
            "4. Click [Register] and copy:",
            "   • Application (client) ID  --> Paste into 'Application (Client) ID' box above",
            "   • Directory (tenant) ID    --> Paste into 'Tenant ID / Domain' box above",
            "5. Go to [Certificates & secrets] -> [+ New client secret] -> Add:",
            "   • Copy the Secret 'Value' (NOT the Secret ID) --> Paste into 'Client Secret' box above",
            "",
            "---------------------------------------------------------------------------------------------------",
            f"STEP 2: GRANT THESE {len(APP_ONLY_REQUIRED_PERMISSIONS)} READ-ONLY MICROSOFT GRAPH 'APPLICATION' PERMISSIONS",
            "---------------------------------------------------------------------------------------------------",
            "In your App Registration -> [API permissions] -> [+ Add a permission] -> [Microsoft Graph] ->",
            "IMPORTANT: Select [Application permissions] (NOT Delegated permissions), add the permissions below,",
            "and click [✓ Grant admin consent for <Tenant>]:",
            "",
            f"{'#':<4} {'APPLICATION PERMISSION NAME':<42} {'WORKLOAD / CATEGORY':<34} {'PURPOSE'}",
            "-" * 115,
        ]
        for idx, item in enumerate(APP_ONLY_REQUIRED_PERMISSIONS, 1):
            lines.append(
                f"{idx:<4} {item['permission']:<42} {item['category']:<34} {item['purpose']}"
            )
        lines.extend(
            [
                "-" * 115,
                "",
                "QUICK COPY-PASTE PERMISSION LIST (All 18 Read-Only Application Permissions):",
                ", ".join(perm_names),
                "",
                "---------------------------------------------------------------------------------------------------",
                "OPTIONAL: 1-CLICK POWERSHELL AUTO-CREATION SCRIPT (Creates App + Secret + All 18 Permissions)",
                "---------------------------------------------------------------------------------------------------",
                "# Run in PowerShell as Global Administrator / Application Administrator:",
                "Connect-MgGraph -Scopes 'Application.ReadWrite.All','AppRoleAssignment.ReadWrite.All','Directory.Read.All'",
                "$graphSp = Get-MgServicePrincipal -Filter \"appId eq '00000003-0000-0000-c000-000000000000'\"",
                "$needed = @(" + ", ".join(f"'{p}'" for p in perm_names) + ")",
                "$appRoles = $graphSp.AppRoles | Where-Object { $_.Value -in $needed -and $_.AllowedMemberTypes -contains 'Application' }",
                "$reqAccess = @(@{ ResourceAppId = '00000003-0000-0000-c000-000000000000'; ResourceAccess = @($appRoles | ForEach-Object { @{ Id = $_.Id; Type = 'Role' } }) })",
                "$app = New-MgApplication -DisplayName 'Enterprise Migration Planner (Read-Only Assessment)' -SignInAudience 'AzureADMyOrg' -RequiredResourceAccess $reqAccess",
                "$sp  = New-MgServicePrincipal -AppId $app.AppId -Tags @('WindowsAzureActiveDirectoryIntegratedApp')",
                "$sec = Add-MgApplicationPassword -ApplicationId $app.Id -PasswordCredential @{ DisplayName = 'DiscoverySecret'; EndDateTime = (Get-Date).AddDays(7) }",
                "foreach ($role in $appRoles) { New-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -PrincipalId $sp.Id -ResourceId $graphSp.Id -AppRoleId $role.Id | Out-Null }",
                "Write-Host \"Tenant ID     : $((Get-MgOrganization).Id)\" -ForegroundColor Cyan",
                "Write-Host \"Client ID     : $($app.AppId)\" -ForegroundColor Green",
                "Write-Host \"Client Secret : $($sec.SecretText)\" -ForegroundColor Yellow",
            ]
        )
        return "\n".join(lines)

    @staticmethod
    def build_verification_powershell(client_id: str, sp_object_id: str = "") -> str:
        """Build a copy-paste PowerShell verification script for the client CISO / Entra Admin."""
        sp_comment = f" (Service Principal Object ID: {sp_object_id})" if sp_object_id else ""
        return (
            f"# Client Self-Verification PowerShell Script (Microsoft Graph PowerShell SDK)\n"
            f"# Verifies that App ID '{client_id}'{sp_comment} has ZERO remaining permissions in the tenant.\n\n"
            f"Connect-MgGraph -Scopes 'Directory.Read.All'\n"
            f"$sp = Get-MgServicePrincipal -Filter \"appId eq '{client_id}'\"\n"
            f"if (-not $sp) {{\n"
            f"    Write-Host '[VERIFIED] Enterprise Application Service Principal is completely removed from tenant.' -ForegroundColor Green\n"
            f"}} else {{\n"
            f"    $grants = Get-MgOAuth2PermissionGrant -Filter \"clientId eq '$($sp.Id)'\"\n"
            f"    $roles  = Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id\n"
            f"    Write-Host \"Enterprise App: $($sp.DisplayName) (ObjectId: $($sp.Id))\"\n"
            f"    Write-Host \"Active Delegated Permission Grants : $($grants.Count)\"\n"
            f"    Write-Host \"Active Application Role Assignments: $($roles.Count)\"\n"
            f"    if ($grants.Count -eq 0 -and $roles.Count -eq 0) {{\n"
            f"        Write-Host '[VERIFIED] ZERO permissions remain granted to this application.' -ForegroundColor Green\n"
            f"    }} else {{\n"
            f"        $grants | Format-List Id, ConsentType, PrincipalId, Scope\n"
            f"    }}\n"
            f"}}"
        )

    # ------------------------------------------------------------------
    # 1. Inspect Current Enterprise App & Active Grants in Tenant
    # ------------------------------------------------------------------
    def inspect_enterprise_app_status(self) -> EntraServicePrincipalStatus:
        """Query live Microsoft Graph to locate the Service Principal and all active permission grants."""
        client_id = self.auth_manager.client_id
        status = EntraServicePrincipalStatus(
            inspected_at_iso=time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
            tenant_id=self.auth_manager.tenant_id,
            client_id=client_id,
            is_shared_microsoft_cli=(client_id.lower() == DEFAULT_PUBLIC_CLIENT_ID.lower()),
        )

        # 1. Organization Info
        org_data = self.graph.get_json(
            "organization",
            params={"$select": "id,displayName,verifiedDomains"},
        )
        if org_data and org_data.get("value"):
            org = org_data["value"][0]
            status.tenant_id = str(org.get("id") or status.tenant_id)
            status.organization_name = str(org.get("displayName") or "")
            for vdom in org.get("verifiedDomains") or []:
                if vdom.get("isDefault"):
                    status.default_domain = str(vdom.get("name") or "")
                    break

        # 2. Locate Service Principal (Enterprise Application) for client_id
        sp_data = self.graph.get_json(
            "servicePrincipals",
            params={
                "$filter": f"appId eq '{client_id}'",
                "$select": "id,appId,displayName,servicePrincipalType,accountEnabled,tags",
            },
        )
        if sp_data is None:
            status.grants_query_ok = False
            if self.graph.permission_warnings:
                w = self.graph.permission_warnings[-1]
                status.grants_query_error = (
                    f"HTTP {w.get('status')} on /{w.get('endpoint')}: {w.get('message')}"
                )
            else:
                status.grants_query_error = (
                    "Failed to query /servicePrincipals (require Application.Read.All or Directory.Read.All)"
                )
        elif sp_data.get("value"):
            sp = sp_data["value"][0]
            status.sp_object_id = str(sp.get("id") or "")
            status.display_name = str(sp.get("displayName") or "")
            status.service_principal_type = str(sp.get("servicePrincipalType") or "Application")
            status.account_enabled = bool(sp.get("accountEnabled", True))
            status.tags = [str(t) for t in (sp.get("tags") or [])]
            status.has_enterprise_app_gallery_tag = any(
                t.lower() == "windowsazureactivedirectoryintegratedapp"
                for t in status.tags
            )

        # 3. Check if Application Registration object also lives in this tenant
        app_data = self.graph.get_json(
            "applications",
            params={
                "$filter": f"appId eq '{client_id}'",
                "$select": "id,appId,displayName",
            },
        )
        if app_data and app_data.get("value"):
            app_obj = app_data["value"][0]
            status.app_object_id = str(app_obj.get("id") or "")
            if not status.display_name:
                status.display_name = str(app_obj.get("displayName") or "")

        if not status.display_name:
            status.display_name = (
                "Microsoft Graph Command Line Tools"
                if status.is_shared_microsoft_cli
                else f"App ({client_id})"
            )

        # 4. Query Active Delegated OAuth2 Permission Grants (`oauth2PermissionGrants`)
        if status.sp_object_id:
            grants_first = self.graph.get_json(
                "oauth2PermissionGrants",
                params={"$filter": f"clientId eq '{status.sp_object_id}'"},
            )
            if grants_first is None:
                status.grants_query_ok = False
                if self.graph.permission_warnings:
                    w = self.graph.permission_warnings[-1]
                    status.grants_query_error = (
                        f"HTTP {w.get('status')} on /{w.get('endpoint')}: {w.get('message')}"
                    )
                else:
                    status.grants_query_error = (
                        "Failed to query /oauth2PermissionGrants (insufficient privileges)"
                    )
            else:
                status.oauth2_permission_grants = list(grants_first.get("value") or [])

            # 5. Query Active Application Role Assignments (`appRoleAssignments`)
            roles_first = self.graph.get_json(
                f"servicePrincipals/{status.sp_object_id}/appRoleAssignments"
            )
            if roles_first is None:
                status.grants_query_ok = False
                if not status.grants_query_error and self.graph.permission_warnings:
                    w = self.graph.permission_warnings[-1]
                    status.grants_query_error = (
                        f"HTTP {w.get('status')} on /{w.get('endpoint')}: {w.get('message')}"
                    )
            else:
                status.app_role_assignments = list(roles_first.get("value") or [])

        perm_url, prop_url = self.build_entra_blade_urls(
            status.sp_object_id, status.client_id
        )
        status.entra_permissions_blade_url = perm_url
        status.entra_properties_blade_url = prop_url
        return status

    # ------------------------------------------------------------------
    # 2. Register a Dedicated, Visible Enterprise Application in Entra ID
    # ------------------------------------------------------------------
    def register_dedicated_enterprise_app(
        self,
        app_name: str = "Enterprise Migration Planner (Read-Only Assessment)",
    ) -> EntraServicePrincipalStatus:
        """Create a dedicated App Registration & Enterprise Application in the tenant.

        Why this is useful for client engagements:
        - Shows up at the top of 'Entra ID -> Enterprise applications' under your exact assessment name
          (tagged with `WindowsAzureActiveDirectoryIntegratedApp`).
        - Separates your assessment permissions from Microsoft's shared `Microsoft Graph Command Line Tools`.
        - Can be completely deleted (`DELETE /servicePrincipals/{id}` & `DELETE /applications/{id}`)
          at the end of the assessment, leaving zero footprint.
        """
        # 1. Create Application Registration with Public Client (localhost PKCE + Device Code) enabled
        app_payload = {
            "displayName": app_name,
            "signInAudience": "AzureADMyOrg",
            "isFallbackPublicClient": True,
            "publicClient": {
                "redirectUris": [
                    "http://localhost",
                    "http://127.0.0.1",
                    "https://login.microsoftonline.com/common/oauth2/nativeclient",
                ]
            },
            "tags": ["WindowsAzureActiveDirectoryIntegratedApp"],
        }
        app_resp = self.graph.request_raw(
            "POST",
            "applications",
            json_body=app_payload,
            extra_headers={"Content-Type": "application/json"},
        )
        if app_resp is None or app_resp.status_code not in (200, 201):
            raise RuntimeError(
                "Failed to create dedicated Application Registration in Entra ID. "
                "Ensure you signed in with the 'permission_lifecycle' scope profile "
                "(requires Application.ReadWrite.All)."
            )

        created_app = app_resp.json()
        new_app_id = str(created_app.get("appId") or "")
        new_app_obj_id = str(created_app.get("id") or "")

        # 2. Instantiate the Enterprise Application (Service Principal) with the gallery visibility tag
        sp_payload = {
            "appId": new_app_id,
            "displayName": app_name,
            "accountEnabled": True,
            "tags": ["WindowsAzureActiveDirectoryIntegratedApp"],
        }
        sp_resp = self.graph.request_raw(
            "POST",
            "servicePrincipals",
            json_body=sp_payload,
            extra_headers={"Content-Type": "application/json"},
        )
        sp_obj_id = ""
        if sp_resp is not None and sp_resp.status_code in (200, 201):
            sp_obj_id = str(sp_resp.json().get("id") or "")

        # Save to local config & switch auth_manager to the new dedicated Client ID
        try:
            CUSTOM_APP_CONFIG_PATH.write_text(
                json.dumps(
                    {
                        "client_id": new_app_id,
                        "app_object_id": new_app_obj_id,
                        "sp_object_id": sp_obj_id,
                        "display_name": app_name,
                        "tenant_id": self.auth_manager.tenant_id,
                        "created_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
        except Exception:
            pass

        self.auth_manager.client_id = new_app_id
        return self.inspect_enterprise_app_status()

    def ensure_visible_in_entra_enterprise_apps(self) -> bool:
        """Add the `WindowsAzureActiveDirectoryIntegratedApp` tag to the current Service Principal
        so it appears under the default 'Enterprise applications' filter in Microsoft Entra Admin Center.
        """
        status = self.inspect_enterprise_app_status()
        if not status.sp_object_id:
            return False
        if status.has_enterprise_app_gallery_tag:
            return True

        new_tags = list(status.tags) + ["WindowsAzureActiveDirectoryIntegratedApp"]
        resp = self.graph.request_raw(
            "PATCH",
            f"servicePrincipals/{status.sp_object_id}",
            json_body={"tags": new_tags},
            extra_headers={"Content-Type": "application/json"},
        )
        return resp is not None and resp.status_code in (200, 204)

    # ------------------------------------------------------------------
    # 3. Revoke All Permissions & Generate Auditor-Ready Offboarding Proof
    # ------------------------------------------------------------------
    def _raw_delete_with_audit(
        self,
        token: str,
        endpoint: str,
        action_type: str,
        target_id: str,
        consent_type: str,
        scopes_or_role: str,
    ) -> RevocationActionRecord:
        """Execute a Graph DELETE request and capture HTTP status + Microsoft Graph `request-id`."""
        url = f"{GRAPH_BASE_URL}/v1.0/{endpoint.lstrip('/')}"
        ts = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
        try:
            resp = requests.delete(
                url,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/json",
                },
                timeout=25,
            )
            req_id = (
                resp.headers.get("request-id")
                or resp.headers.get("client-request-id")
                or "N/A"
            )
            succeeded = resp.status_code in (200, 202, 204, 404)
            detail = "Successfully revoked (HTTP 204 No Content)" if resp.status_code == 204 else ""
            if not succeeded:
                try:
                    err = resp.json().get("error", {})
                    detail = f"{err.get('code', '')}: {err.get('message', '')}"[:220]
                except Exception:
                    detail = resp.text[:200]
            return RevocationActionRecord(
                action_type=action_type,
                target_id=target_id,
                endpoint=f"DELETE /v1.0/{endpoint.lstrip('/')}",
                consent_type=consent_type,
                scopes_or_role=scopes_or_role,
                http_status=resp.status_code,
                succeeded=succeeded,
                graph_request_id=req_id,
                timestamp_iso=ts,
                detail=detail,
            )
        except Exception as exc:
            return RevocationActionRecord(
                action_type=action_type,
                target_id=target_id,
                endpoint=f"DELETE /v1.0/{endpoint.lstrip('/')}",
                consent_type=consent_type,
                scopes_or_role=scopes_or_role,
                http_status=0,
                succeeded=False,
                graph_request_id="N/A",
                timestamp_iso=ts,
                detail=str(exc),
            )

    def revoke_permissions_and_offboard(
        self,
        delete_service_principal_if_custom: bool = True,
        force_delete_service_principal: bool = False,
        clear_local_session: bool = True,
    ) -> PermissionRevocationReceipt:
        """Revoke all OAuth2 permission grants & app roles in the tenant, verify 0 grants remain,
        clear local cached tokens, and return a formal PermissionRevocationReceipt.
        """
        pre_status = self.inspect_enterprise_app_status()
        session = self.auth_manager.session_info
        admin_upn = session.user_principal_name if session else "Admin / Service Principal"

        receipt = PermissionRevocationReceipt(
            revoked_at_iso=time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
            tenant_id=pre_status.tenant_id,
            organization_name=pre_status.organization_name,
            default_domain=pre_status.default_domain,
            admin_upn=admin_upn,
            client_id=pre_status.client_id,
            sp_object_id=pre_status.sp_object_id,
            app_object_id=pre_status.app_object_id,
            app_display_name=pre_status.display_name,
            is_shared_microsoft_cli=pre_status.is_shared_microsoft_cli,
            grants_found_before=list(pre_status.oauth2_permission_grants),
            app_roles_found_before=list(pre_status.app_role_assignments),
            entra_permissions_blade_url=pre_status.entra_permissions_blade_url,
            entra_properties_blade_url=pre_status.entra_properties_blade_url,
            entra_audit_logs_url=pre_status.entra_audit_logs_url,
            verification_powershell_script=self.build_verification_powershell(
                pre_status.client_id, pre_status.sp_object_id
            ),
            verification_graph_explorer_url=(
                f"https://developer.microsoft.com/en-us/graph/graph-explorer"
                f"?request=oauth2PermissionGrants%3F%24filter%3DclientId%20eq%20'{pre_status.sp_object_id}'&version=v1.0"
                if pre_status.sp_object_id
                else "https://developer.microsoft.com/en-us/graph/graph-explorer"
            ),
        )

        token = self.auth_manager.get_token()
        try:
            # 1. Revoke every Delegated OAuth2 Permission Grant (`oauth2PermissionGrants`)
            for grant in pre_status.oauth2_permission_grants:
                gid = str(grant.get("id") or "")
                if not gid:
                    continue
                ctype = str(grant.get("consentType") or "Principal")
                scope_str = str(grant.get("scope") or "").strip()
                act = self._raw_delete_with_audit(
                    token=token,
                    endpoint=f"oauth2PermissionGrants/{gid}",
                    action_type="Revoke Delegated OAuth2 Permission Grant",
                    target_id=gid,
                    consent_type=f"{ctype} ({'Tenant-Wide Admin Consent' if ctype == 'AllPrincipals' else 'User Delegated Consent'})",
                    scopes_or_role=scope_str,
                )
                receipt.revocation_actions.append(act)

            # 2. Revoke every Application Role Assignment (`appRoleAssignments`)
            if pre_status.sp_object_id:
                for role_asgn in pre_status.app_role_assignments:
                    aid = str(role_asgn.get("id") or "")
                    if not aid:
                        continue
                    r_name = str(role_asgn.get("resourceDisplayName") or "Microsoft Graph")
                    act = self._raw_delete_with_audit(
                        token=token,
                        endpoint=f"servicePrincipals/{pre_status.sp_object_id}/appRoleAssignments/{aid}",
                        action_type="Revoke Application Role Assignment",
                        target_id=aid,
                        consent_type="Application Permission (App-Only)",
                        scopes_or_role=f"{r_name} (Role ID: {role_asgn.get('appRoleId', '')})",
                    )
                    receipt.revocation_actions.append(act)

            # 3. Optionally Delete Service Principal & App Registration if custom or forced
            should_delete_sp = force_delete_service_principal or (
                delete_service_principal_if_custom and not pre_status.is_shared_microsoft_cli
            )
            if should_delete_sp and pre_status.sp_object_id:
                sp_act = self._raw_delete_with_audit(
                    token=token,
                    endpoint=f"servicePrincipals/{pre_status.sp_object_id}",
                    action_type="Delete Enterprise Application (Service Principal)",
                    target_id=pre_status.sp_object_id,
                    consent_type="Enterprise App Removal",
                    scopes_or_role=pre_status.display_name,
                )
                receipt.revocation_actions.append(sp_act)
                receipt.service_principal_deleted = sp_act.succeeded

                if pre_status.app_object_id:
                    app_act = self._raw_delete_with_audit(
                        token=token,
                        endpoint=f"applications/{pre_status.app_object_id}",
                        action_type="Delete Application Registration",
                        target_id=pre_status.app_object_id,
                        consent_type="App Registration Removal",
                        scopes_or_role=pre_status.display_name,
                    )
                    receipt.revocation_actions.append(app_act)
                    receipt.application_deleted = app_act.succeeded
        finally:
            self.auth_manager.release_token(token)

        # 4. Post-Revocation Live Verification Query
        total_before = len(pre_status.oauth2_permission_grants) + len(
            pre_status.app_role_assignments
        )
        failed_deletes = [a for a in receipt.revocation_actions if not a.succeeded]

        if receipt.service_principal_deleted:
            receipt.grants_remaining_after = []
            receipt.app_roles_remaining_after = []
            receipt.verified_zero_permissions = True
            receipt.verification_note = (
                f"VERIFIED: Enterprise Application Service Principal ({pre_status.sp_object_id}) "
                f"was completely deleted from tenant {pre_status.tenant_id}. Zero permissions remain."
            )
        else:
            post_status = self.inspect_enterprise_app_status()
            receipt.grants_remaining_after = list(post_status.oauth2_permission_grants)
            receipt.app_roles_remaining_after = list(post_status.app_role_assignments)
            total_after = len(receipt.grants_remaining_after) + len(
                receipt.app_roles_remaining_after
            )

            if not pre_status.sp_object_id:
                receipt.verified_zero_permissions = False
                receipt.verification_note = (
                    f"UNVERIFIED: Could not locate Service Principal for App ID '{pre_status.client_id}' "
                    f"in tenant '{pre_status.tenant_id}'. ({pre_status.grants_query_error or 'Not provisioned in tenant'})"
                )
            elif not pre_status.grants_query_ok or not post_status.grants_query_ok:
                receipt.verified_zero_permissions = False
                err_msg = post_status.grants_query_error or pre_status.grants_query_error
                receipt.verification_note = (
                    f"UNVERIFIED: Current token could not read tenant permission grants ({err_msg}). "
                    f"Ensure Directory.Read.All / Application.Read.All is granted before verifying."
                )
            elif failed_deletes:
                receipt.verified_zero_permissions = False
                first_err = failed_deletes[0]
                receipt.verification_note = (
                    f"ACTION REQUIRED: {len(failed_deletes)} revocation DELETE call(s) failed "
                    f"(HTTP {first_err.http_status}: {first_err.detail}). "
                    f"{total_after} permission grant(s) remain active. Use the Entra Portal Deep-Link or PowerShell script below to remove."
                )
            elif total_before == 0 and len(receipt.revocation_actions) == 0:
                receipt.verified_zero_permissions = False
                receipt.verification_note = (
                    f"NO GRANTS WERE REVOKED IN THIS RUN: 0 active tenant-wide or delegated grants were present on "
                    f"'{pre_status.display_name}' ({pre_status.client_id}) prior to this run. "
                    f"(If you registered a new custom App-Only Client ID, enter that Client ID before inspecting or revoking.)"
                )
            elif total_after == 0:
                receipt.verified_zero_permissions = True
                receipt.verification_note = (
                    f"VERIFIED: Revoked {len(receipt.revocation_actions)} grant(s) and confirmed via live post-revocation query "
                    f"(`/v1.0/oauth2PermissionGrants?$filter=clientId eq '{pre_status.sp_object_id}'`) "
                    f"that 0 active permission grants and 0 app role assignments remain."
                )
            else:
                receipt.verified_zero_permissions = False
                receipt.verification_note = (
                    f"ACTION REQUIRED: {total_after} permission grant(s) remain active because the current "
                    f"read-only token lacked `DelegatedPermissionGrant.ReadWrite.All`. "
                    f"Sign in with Scope Profile 'permission_lifecycle' (Revoke/Manage Permissions) "
                    f"or click the Entra Admin Center Deep-Link below to revoke in 1 click."
                )

        # 5. Clear Local Token Cache (`~/.enterprise_migration_planner_session.json`)
        if clear_local_session:
            self.auth_manager.clear_cached_session()
            receipt.local_cache_cleared = not SESSION_CACHE_PATH.exists()

        return receipt
