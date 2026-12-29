"""Identity, Organization, Users, Licensing, SSO Apps, MFA, Admin Roles, and Conditional Access Collector."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from core.graph_client import GraphClient


# Friendly names for common Microsoft 365 / Entra SKU part numbers
SKU_FRIENDLY_NAMES: Dict[str, str] = {
    "SPE_E5": "Microsoft 365 E5",
    "SPE_E3": "Microsoft 365 E3",
    "SPE_F1": "Microsoft 365 F3 / Frontline",
    "M365_F1": "Microsoft 365 F1",
    "SPB": "Microsoft 365 Business Premium",
    "O365_BUSINESS_PREMIUM": "Microsoft 365 Business Standard",
    "SMB_BUSINESS_ESSENTIALS": "Microsoft 365 Business Basic",
    "ENTERPRISEPREMIUM": "Office 365 E5",
    "ENTERPRISEPACK": "Office 365 E3",
    "DESKLESSPACK": "Office 365 F3",
    "EXCHANGEENTERPRISE": "Exchange Online (Plan 2)",
    "EXCHANGESTANDARD": "Exchange Online (Plan 1)",
    "EXCHANGEDESKLESS": "Exchange Online Kiosk",
    "AAD_PREMIUM": "Microsoft Entra ID P1",
    "AAD_PREMIUM_P2": "Microsoft Entra ID P2",
    "EMS": "Enterprise Mobility + Security E3",
    "EMSPREMIUM": "Enterprise Mobility + Security E5",
    "INTUNE_A": "Microsoft Intune Plan 1",
    "ATP_ENTERPRISE": "Microsoft Defender for Office 365 (Plan 1)",
    "THREAT_INTELLIGENCE": "Microsoft Defender for Office 365 (Plan 2)",
    "WIN_DEF_ATP": "Microsoft Defender for Endpoint",
    "MCOEV": "Microsoft Teams Phone Standard",
    "MCOPSTN1": "Microsoft Teams Domestic Calling Plan",
    "FLOW_FREE": "Power Automate Free",
    "POWER_BI_STANDARD": "Power BI (Free)",
    "POWER_BI_PRO": "Power BI Pro",
}

VPN_KEYWORDS = [
    "globalprotect",
    "palo alto",
    "forticlient",
    "fortinet",
    "fortigate",
    "anyconnect",
    "cisco secure client",
    "zscaler",
    "pulse secure",
    "ivanti",
    "openvpn",
    "tailscale",
    "cloudflare warp",
    "netskope",
    "checkpoint",
    "sonicwall",
]

VDI_KEYWORDS = [
    "windows 365",
    "azure virtual desktop",
    "windows virtual desktop",
    "citrix",
    "vmware horizon",
    "teamviewer",
    "anydesk",
    "beyondtrust",
]

TRAINING_SECURITY_KEYWORDS = {
    "KnowBe4": ["knowbe4"],
    "Mimecast": ["mimecast"],
    "Proofpoint": ["proofpoint"],
    "Sophos": ["sophos"],
    "Darktrace": ["darktrace"],
    "CrowdStrike": ["crowdstrike", "falcon"],
    "SentinelOne": ["sentinelone"],
    "ServiceNow": ["servicenow"],
    "Jira / Atlassian": ["atlassian", "jira"],
    "SAP": ["sap "],
    "Salesforce": ["salesforce"],
    "Slack": ["slack"],
    "Zoom": ["zoom"],
    "DocuSign": ["docusign"],
    "Veeam": ["veeam"],
    "Leena AI": ["leena"],
}


@dataclass
class IdentityDiscoveryResult:
    """Structured Identity & Access Management discovery output."""

    tenant_id: str = ""
    organization_name: str = ""
    default_domain: str = ""
    country_letter_code: str = ""
    technical_notification_mails: List[str] = field(default_factory=list)
    on_premises_sync_enabled: bool = False
    on_premises_last_sync: str = ""

    # Users & Demographics
    total_user_objects: int = 0
    active_member_users: int = 0
    guest_users: int = 0
    disabled_users: int = 0
    hybrid_synced_users: int = 0
    cloud_only_users: int = 0
    unlicensed_mail_accounts: List[Dict[str, str]] = field(default_factory=list)
    user_map_by_upn: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    office_locations: Dict[str, int] = field(default_factory=dict)
    countries: Dict[str, int] = field(default_factory=dict)
    languages: Dict[str, int] = field(default_factory=dict)
    departments: Dict[str, int] = field(default_factory=dict)
    companies: Dict[str, int] = field(default_factory=dict)

    # Licenses
    active_skus: List[Dict[str, Any]] = field(default_factory=list)
    sku_id_to_name: Dict[str, str] = field(default_factory=dict)
    total_paid_licenses: int = 0
    has_defender_for_o365: bool = False
    has_intune_license: bool = False
    has_teams_phone_license: bool = False
    has_purview_e5_compliance: bool = False

    # Authentication & MFA
    mfa_registered_users: int = 0
    mfa_total_evaluated: int = 0
    passwordless_users: int = 0
    auth_methods_counts: Dict[str, int] = field(default_factory=dict)
    enabled_auth_methods_policy: List[str] = field(default_factory=list)
    mfa_by_upn: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    # Enterprise Apps (SAML / OIDC / VPN / VDI / SCIM)
    saml_apps: List[str] = field(default_factory=list)
    oidc_apps: List[str] = field(default_factory=list)
    detected_vpn_systems: List[str] = field(default_factory=list)
    detected_vdi_systems: List[str] = field(default_factory=list)
    detected_ecosystem_tools: Dict[str, List[str]] = field(default_factory=dict)
    scim_provisioned_apps: List[str] = field(default_factory=list)

    # Conditional Access & Restrictions
    ca_policies_total: int = 0
    ca_policies_enabled: int = 0
    ca_policy_names: List[str] = field(default_factory=list)
    ca_policy_details: List[str] = field(default_factory=list)
    country_restricted_policies: List[str] = field(default_factory=list)
    named_locations: List[str] = field(default_factory=list)
    session_timeout_policies: List[str] = field(default_factory=list)
    device_compliance_ca_policies: List[str] = field(default_factory=list)

    # Identity Traps (UPN vs Primary SMTP Mismatches)
    upn_smtp_mismatch_count: int = 0
    upn_smtp_mismatch_samples: List[str] = field(default_factory=list)

    # Directory Admin Roles & Contacts
    role_contacts: Dict[str, List[str]] = field(default_factory=dict)
    admin_role_summary: List[str] = field(default_factory=list)


class IdentityCollector:
    """Collects Organization, Users, SKUs, Auth/MFA, Enterprise Apps, Conditional Access, and Roles."""

    def __init__(self, graph: GraphClient) -> None:
        self.graph = graph

    def collect(self) -> IdentityDiscoveryResult:
        res = IdentityDiscoveryResult()

        # 1. Organization Details & Hybrid AD Sync
        org_data = self.graph.get_json(
            "organization",
            params={
                "$select": "id,displayName,verifiedDomains,onPremisesSyncEnabled,onPremisesLastSyncDateTime,countryLetterCode,technicalNotificationMails"
            },
        )
        if org_data and org_data.get("value"):
            org = org_data["value"][0]
            res.tenant_id = str(org.get("id", ""))
            res.organization_name = str(org.get("displayName", ""))
            res.country_letter_code = str(org.get("countryLetterCode", "") or "")
            res.technical_notification_mails = list(
                org.get("technicalNotificationMails") or []
            )
            res.on_premises_sync_enabled = bool(org.get("onPremisesSyncEnabled"))
            res.on_premises_last_sync = str(
                org.get("onPremisesLastSyncDateTime") or ""
            )
            for vdom in org.get("verifiedDomains") or []:
                if vdom.get("isDefault"):
                    res.default_domain = str(vdom.get("name", ""))
                    break

        # 2. Subscribed SKUs (Licenses)
        skus = self.graph.get_paginated("subscribedSkus")
        for sku in skus:
            if sku.get("capabilityStatus") not in ("Enabled", "Warning"):
                continue
            part = str(sku.get("skuPartNumber", ""))
            sku_id = str(sku.get("skuId", ""))
            consumed = int(sku.get("consumedUnits", 0))
            enabled_units = int(
                (sku.get("prepaidUnits") or {}).get("enabled", 0)
            )
            friendly = SKU_FRIENDLY_NAMES.get(part, part)
            if sku_id:
                res.sku_id_to_name[sku_id] = friendly
            res.active_skus.append(
                {
                    "skuId": sku_id,
                    "skuPartNumber": part,
                    "friendlyName": friendly,
                    "consumedUnits": consumed,
                    "enabledUnits": enabled_units,
                }
            )
            # Count primary user-seat SKUs toward total_paid_licenses
            if any(
                k in part
                for k in (
                    "SPE_",
                    "ENTERPRISE",
                    "BUSINESS",
                    "EXCHANGE",
                    "SPB",
                    "DESKLESS",
                    "M365_F",
                )
            ):
                res.total_paid_licenses += max(consumed, enabled_units)

            part_upper = part.upper()
            if "ATP" in part_upper or "THREAT" in part_upper or "SPE_E5" in part_upper:
                res.has_defender_for_o365 = True
            if "INTUNE" in part_upper or "SPE_" in part_upper or "EMS" in part_upper or "SPB" in part_upper:
                res.has_intune_license = True
            if "MCOEV" in part_upper or "SPE_E5" in part_upper or "ENTERPRISEPREMIUM" in part_upper:
                res.has_teams_phone_license = True
            if "SPE_E5" in part_upper or "COMPLIANCE" in part_upper or "ENTERPRISEPREMIUM" in part_upper:
                res.has_purview_e5_compliance = True

        # 3. Users & Demographics
        users = self.graph.get_paginated(
            "users",
            params={
                "$select": "id,userPrincipalName,displayName,mail,accountEnabled,userType,officeLocation,city,country,preferredLanguage,department,jobTitle,companyName,onPremisesSyncEnabled,assignedLicenses",
                "$top": 999,
            },
            max_pages=25,
        )
        res.total_user_objects = len(users)
        loc_counter: Counter[str] = Counter()
        country_counter: Counter[str] = Counter()
        lang_counter: Counter[str] = Counter()
        dept_counter: Counter[str] = Counter()
        comp_counter: Counter[str] = Counter()

        for u in users:
            upn = str(u.get("userPrincipalName", "")).lower()
            if upn:
                res.user_map_by_upn[upn] = u

            utype = str(u.get("userType", "Member"))
            enabled = bool(u.get("accountEnabled", True))
            licenses = u.get("assignedLicenses") or []
            mail = str(u.get("mail") or "").strip()

            if utype.lower() == "guest" or "#ext#" in upn:
                res.guest_users += 1
                continue

            if enabled:
                res.active_member_users += 1
                if mail and upn and mail.lower() != upn.lower():
                    res.upn_smtp_mismatch_count += 1
                    if len(res.upn_smtp_mismatch_samples) < 8:
                        res.upn_smtp_mismatch_samples.append(f"{upn} != {mail}")
            else:
                res.disabled_users += 1
                # Disabled member account with a valid email & no paid license is a classic Exchange Online Shared/Resource Mailbox
                if mail and len(licenses) == 0:
                    res.unlicensed_mail_accounts.append(
                        {
                            "id": str(u.get("id", "")),
                            "upn": upn,
                            "displayName": str(u.get("displayName", "")),
                            "mail": mail,
                            "department": str(u.get("department") or ""),
                        }
                    )

            if u.get("onPremisesSyncEnabled"):
                res.hybrid_synced_users += 1
            else:
                res.cloud_only_users += 1

            office = str(u.get("officeLocation") or u.get("city") or "").strip()
            if office:
                loc_counter[office] += 1

            country = str(u.get("country") or "").strip()
            if country:
                country_counter[country] += 1

            lang = str(u.get("preferredLanguage") or "").strip()
            if lang:
                lang_counter[lang] += 1

            dept = str(u.get("department") or "").strip()
            if dept:
                dept_counter[dept] += 1

            comp = str(u.get("companyName") or "").strip()
            if comp:
                comp_counter[comp] += 1

        res.office_locations = dict(loc_counter.most_common(25))
        res.countries = dict(country_counter.most_common(20))
        res.languages = dict(lang_counter.most_common(15))
        res.departments = dict(dept_counter.most_common(20))
        res.companies = dict(comp_counter.most_common(15))

        if res.total_paid_licenses == 0:
            res.total_paid_licenses = max(res.active_member_users, 1)

        # 4. Authentication Methods & MFA Registration Stats
        auth_reg = self.graph.get_paginated(
            "reports/authenticationMethods/userRegistrationDetails",
            max_pages=10,
        )
        method_counter: Counter[str] = Counter()
        if auth_reg:
            res.mfa_total_evaluated = len(auth_reg)
            for row in auth_reg:
                r_upn = str(row.get("userPrincipalName") or "").strip().lower()
                is_mfa = bool(row.get("isMfaRegistered"))
                is_pwdless = bool(row.get("isPasswordlessCapable"))
                methods = [str(m) for m in (row.get("methodsRegistered") or [])]
                if r_upn:
                    res.mfa_by_upn[r_upn] = {
                        "isMfaRegistered": is_mfa,
                        "isPasswordlessCapable": is_pwdless,
                        "methodsRegistered": methods,
                    }
                if is_mfa:
                    res.mfa_registered_users += 1
                if is_pwdless:
                    res.passwordless_users += 1
                for m in methods:
                    method_counter[m] += 1
            res.auth_methods_counts = dict(method_counter.most_common(10))

        auth_policy = self.graph.get_json("policies/authenticationMethodsPolicy")
        if auth_policy:
            for cfg in auth_policy.get("authenticationMethodConfigurations") or []:
                if cfg.get("state") == "enabled":
                    res.enabled_auth_methods_policy.append(str(cfg.get("id", "")))

        # 5. Enterprise Applications (SAML, OIDC, VPN, VDI, Ecosystem Tools)
        sps = self.graph.get_paginated(
            "servicePrincipals",
            params={
                "$select": "id,appId,displayName,preferredSingleSignOnMode,servicePrincipalType,tags,accountEnabled",
                "$top": 999,
            },
            max_pages=5,
        )
        for sp in sps:
            name = str(sp.get("displayName") or "").strip()
            if not name:
                continue
            name_lower = name.lower()
            sso_mode = str(sp.get("preferredSingleSignOnMode") or "").lower()
            tags = [str(t).lower() for t in (sp.get("tags") or [])]

            if sso_mode == "saml":
                res.saml_apps.append(name)
            elif sso_mode in ("oidc", "oauth", "password") and "windowsazureactivedirectoryintegratedapp" in tags:
                res.oidc_apps.append(name)

            if any(vk in name_lower for vk in VPN_KEYWORDS):
                if name not in res.detected_vpn_systems:
                    res.detected_vpn_systems.append(name)

            if any(vdi in name_lower for vdi in VDI_KEYWORDS):
                if name not in res.detected_vdi_systems:
                    res.detected_vdi_systems.append(name)

            for category, kw_list in TRAINING_SECURITY_KEYWORDS.items():
                if any(k in name_lower for k in kw_list):
                    res.detected_ecosystem_tools.setdefault(category, [])
                    if name not in res.detected_ecosystem_tools[category]:
                        res.detected_ecosystem_tools[category].append(name)

        # 6. Conditional Access Policies & Named Locations
        named_locs = self.graph.get_paginated("identity/conditionalAccess/namedLocations")
        for nl in named_locs:
            nl_name = str(nl.get("displayName") or "")
            countries_list = nl.get("countriesAndRegions") or []
            if countries_list:
                res.named_locations.append(f"{nl_name} ({', '.join(countries_list[:8])})")
            elif nl_name:
                res.named_locations.append(nl_name)

        ca_policies = self.graph.get_paginated("identity/conditionalAccess/policies")
        res.ca_policies_total = len(ca_policies)
        for cap in ca_policies:
            p_name = str(cap.get("displayName") or "Unnamed Policy")
            p_state = str(cap.get("state") or "")
            if p_state == "enabled":
                res.ca_policies_enabled += 1
            res.ca_policy_names.append(f"{p_name} [{p_state}]")

            conditions = cap.get("conditions") or {}
            locations_cond = conditions.get("locations") or {}
            if locations_cond.get("includeLocations") or locations_cond.get("excludeLocations"):
                res.country_restricted_policies.append(p_name)

            session_controls = cap.get("sessionControls") or {}
            sign_in_freq = session_controls.get("signInFrequency") or {}
            if sign_in_freq.get("isEnabled"):
                val = sign_in_freq.get("value")
                unit = sign_in_freq.get("type")
                res.session_timeout_policies.append(f"{p_name} ({val} {unit})")

            grant_controls = cap.get("grantControls") or {}
            built_in = grant_controls.get("builtInControls") or []
            if "compliantDevice" in built_in or "domainJoinedDevice" in built_in:
                res.device_compliance_ca_policies.append(p_name)

            # Build per-policy detailed breakdown for the new bottom section
            apps_cond = (conditions.get("applications") or {}).get("includeApplications") or []
            users_cond = conditions.get("users") or {}
            excl_users = len(users_cond.get("excludeUsers") or []) + len(users_cond.get("excludeGroups") or [])
            platforms = ((conditions.get("platforms") or {}).get("includePlatforms")) or ["all"]
            client_types = conditions.get("clientAppTypes") or ["all"]
            grants_str = ", ".join(built_in) if built_in else "session/custom"
            res.ca_policy_details.append(
                f"{p_name} [{p_state}] -> Apps: {', '.join(str(a) for a in apps_cond[:3]) or 'None'} | "
                f"Platforms: {', '.join(str(p) for p in platforms)} | Clients: {', '.join(str(c) for c in client_types)} | "
                f"Grant: {grants_str} | Excluded Users/Groups: {excl_users}"
            )

        # 7. Directory Admin Roles & Contacts
        roles = self.graph.get_paginated(
            "directoryRoles",
            params={"$expand": "members($select=id,displayName,mail,userPrincipalName)"},
        )
        for r in roles:
            r_name = str(r.get("displayName") or "")
            members = r.get("members") or []
            if not members:
                continue
            member_strs: List[str] = []
            for m in members:
                m_name = str(m.get("displayName") or "")
                m_mail = str(m.get("mail") or m.get("userPrincipalName") or "")
                if m_name and m_mail:
                    member_strs.append(f"{m_name} ({m_mail})")
                elif m_mail or m_name:
                    member_strs.append(m_mail or m_name)
            if member_strs:
                res.role_contacts[r_name] = member_strs
                res.admin_role_summary.append(f"{r_name}: {len(member_strs)} assigned ({', '.join(member_strs[:3])})")

        return res

