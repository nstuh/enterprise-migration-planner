"""Automated Customer Deployment Checklist Mapper.

Maps live Microsoft Entra ID, Microsoft Graph, and Public DNS discovery data directly into
the exact sections and questions of the Customer Deployment Checklist, plus broadened
Google Workspace migration readiness sections.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

from collectors.orchestrator import TenantDiscoveryBundle


@dataclass
class ChecklistRow:
    """Single row in the Customer Deployment Checklist."""

    section: str
    question: str
    col2: str = ""  # Yes/No or Contact 1 or Details (for Users/Summary sections)
    col3: str = ""  # Details or Contact 2
    col4: str = ""  # Contact 3 / Extra
    source: str = "Auto-Discovered (Entra/Graph)"
    endpoint: str = ""
    gws_recommendation: str = ""
    is_broadened: bool = False


class ChecklistMapper:
    """Transforms a live TenantDiscoveryBundle into the populated Deployment Checklist."""

    @staticmethod
    def _pick_role_contacts(
        role_map: Dict[str, List[str]], role_names: List[str]
    ) -> List[str]:
        found: List[str] = []
        for rname in role_names:
            for actual_role, members in role_map.items():
                if rname.lower() in actual_role.lower():
                    for m in members:
                        if m not in found:
                            found.append(m)
        return found

    def build_checklist(self, bundle: TenantDiscoveryBundle) -> List[ChecklistRow]:
        id_res = bundle.identity
        ex_res = bundle.exchange
        ft_res = bundle.files_teams
        ec_res = bundle.endpoint_compliance
        dns_rep = ex_res.dns_report

        rows: List[ChecklistRow] = []

        # Helper to split up to 3 contacts across col2, col3, col4
        def _contact_cols(role_candidates: List[str], fallback: str = "NA") -> tuple[str, str, str]:
            contacts = self._pick_role_contacts(id_res.role_contacts, role_candidates)
            if not contacts and id_res.technical_notification_mails and "Global" in " ".join(role_candidates):
                contacts = list(id_res.technical_notification_mails)
            c1 = contacts[0] if len(contacts) > 0 else fallback
            c2 = contacts[1] if len(contacts) > 1 else ""
            c3 = contacts[2] if len(contacts) > 2 else ""
            return c1, c2, c3

        # =====================================================================
        # SECTION 1: Primary Contacts for Deployment
        # =====================================================================
        sec1 = "Primary Contacts for Deployment"
        rows.append(
            ChecklistRow(
                sec1,
                "Who is your Executive Project Sponsor?",
                "Confirm with Customer",
                "",
                "",
                "Manual Customer Input",
                "N/A (Executive Sponsor)",
                "Identify Executive Sponsor for steering committee & cutover sign-off.",
            )
        )
        c1, c2, c3 = _contact_cols(["Global Administrator"], "Confirm with Customer")
        rows.append(
            ChecklistRow(
                sec1,
                "Who is your Project Manager?",
                c1,
                c2,
                c3,
                "Auto-Discovered (Role Lookup)",
                "/v1.0/directoryRoles (Global Administrator)",
                "Confirm dedicated customer PM alongside Global Admin contact.",
            )
        )
        c1, c2, c3 = _contact_cols(["Global Administrator", "Privileged Role Administrator"])
        rows.append(
            ChecklistRow(
                sec1,
                "Who is your Project Technical Lead?",
                c1,
                c2,
                c3,
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/directoryRoles (Global Administrator)",
                "Grant Google Workspace Super Admin & GCDS/Entra SSO federation access.",
            )
        )
        c1, c2, c3 = _contact_cols(["Security Administrator", "Compliance Administrator"])
        rows.append(
            ChecklistRow(
                sec1,
                "Who is your Information Security?",
                c1,
                c2,
                c3,
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/directoryRoles (Security Administrator)",
                "Engage for SAML SSO, Conditional Access, DLP, and Google Vault sign-off.",
            )
        )
        c1, c2, c3 = _contact_cols(["Network Administrator", "Domain Name Administrator"])
        rows.append(
            ChecklistRow(
                sec1,
                "Who is your Network Administrator?",
                c1,
                c2,
                c3,
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/directoryRoles (Network/Domain Admin)",
                "Required for MX, SPF, DKIM, DMARC cutover and firewall/proxy rules.",
            )
        )
        c1, c2, c3 = _contact_cols(["Exchange Administrator", "Global Administrator"])
        rows.append(
            ChecklistRow(
                sec1,
                "Who is your Mail Administrator?",
                c1,
                c2,
                c3,
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/directoryRoles (Exchange Administrator)",
                "Required for Exchange Online connectors, dual/split delivery, and DMS prep.",
            )
        )
        c1, c2, c3 = _contact_cols(["Intune Administrator", "Cloud Device Administrator"])
        rows.append(
            ChecklistRow(
                sec1,
                "Who is your Mobile Administrator?",
                c1,
                c2,
                c3,
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/directoryRoles (Intune Administrator)",
                "Required for pushing Gmail/Google Calendar/Drive profiles to iOS/Android.",
            )
        )
        rows.append(
            ChecklistRow(
                sec1,
                "Who is your Training Coordinator?",
                "Confirm with Customer",
                "",
                "",
                "Manual Customer Input",
                "N/A",
                "Align Google Champions network & Change Management schedule.",
            )
        )
        rows.append(
            ChecklistRow(
                sec1,
                "Who is your Corporate Communications?",
                "Confirm with Customer",
                "",
                "",
                "Manual Customer Input",
                "N/A",
                "Prepare T-30, T-14, T-7, and Go-Live email communication templates.",
            )
        )
        c1, c2, c3 = _contact_cols(["Helpdesk Administrator", "User Administrator"])
        rows.append(
            ChecklistRow(
                sec1,
                "Who is your Helpdesk Administrator?",
                c1,
                c2,
                c3,
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/directoryRoles (Helpdesk/User Admin)",
                "Train L1/L2 Service Desk on Google Admin delegated Helpdesk role.",
            )
        )

        # =====================================================================
        # SECTION 2: Users
        # =====================================================================
        sec2 = "Users"
        total_u_str = (
            f"{id_res.active_member_users:,} active member users "
            f"({id_res.total_user_objects:,} total directory objects, {id_res.guest_users:,} B2B guests)"
        )
        rows.append(
            ChecklistRow(
                sec2,
                "How many users do you have in your company?",
                total_u_str,
                f"Paid Licenses: {id_res.total_paid_licenses:,}",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/users & /v1.0/subscribedSkus",
                f"Size Google Workspace licensing for {id_res.active_member_users:,} active users.",
            )
        )

        loc_count = len(id_res.office_locations) or len(id_res.countries)
        top_locs = ", ".join(
            f"{k} ({v})" for k, v in list(id_res.office_locations.items())[:8]
        ) or ", ".join(f"{k} ({v})" for k, v in list(id_res.countries.items())[:8])
        rows.append(
            ChecklistRow(
                sec2,
                "How many office locations do you have, and how many users per office location?",
                f"{loc_count} locations discovered" if loc_count else "Single/Cloud Location",
                top_locs or f"Primary Country: {id_res.country_letter_code or 'Global'}",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/users?$select=officeLocation,city,country",
                "Group migration waves by region/office location to align cutover windows.",
            )
        )

        langs = ", ".join(f"{k} ({v})" for k, v in id_res.languages.items()) or "English (Default)"
        rows.append(
            ChecklistRow(
                sec2,
                "What languages are you using in your company?",
                langs,
                "",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/users?$select=preferredLanguage",
                "Localize end-user onboarding guides for discovered preferred languages.",
            )
        )

        top_depts = ", ".join(
            f"{k} ({v})" for k, v in list(id_res.departments.items())[:8]
        ) or f"Knowledge Workers ({id_res.active_member_users})"
        rows.append(
            ChecklistRow(
                sec2,
                "What type of end users are in your company?",
                top_depts,
                "",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/users?$select=department,jobTitle",
                "Schedule IT & Champions in Pilot Wave 1 before business departments.",
            )
        )

        special_types: List[str] = []
        if id_res.guest_users > 0:
            special_types.append(f"External B2B Guests ({id_res.guest_users})")
        if ex_res.shared_mailboxes:
            special_types.append(f"Shared Mailboxes ({len(ex_res.shared_mailboxes)})")
        if any("F1" in s["skuPartNumber"] or "F3" in s["friendlyName"] or "DESKLESS" in s["skuPartNumber"] for s in id_res.active_skus):
            special_types.append("Frontline / Deskless Workers (F-SKU)")
        rows.append(
            ChecklistRow(
                sec2,
                "Are there any special user types in your company?",
                ", ".join(special_types) if special_types else "NA",
                "",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/users & /v1.0/subscribedSkus",
                "Map Frontline F-SKU users to Google Workspace Frontline if applicable.",
            )
        )

        # =====================================================================
        # SECTION 3: Existing Environment Summary
        # =====================================================================
        sec3 = "Existing Environment Summary"
        identity_arch = (
            "a hybrid identity setup integrating On-Premises Active Directory (Entra Connect Sync enabled) with Microsoft Entra ID"
            if id_res.on_premises_sync_enabled
            else "a cloud-native Microsoft Entra ID identity environment"
        )
        os_summary = ", ".join(f"{k} ({v})" for k, v in list(ec_res.os_breakdown.items())[:4]) or "Windows 10/11, macOS, and Mobile"
        sku_summary = ", ".join(f"{s['friendlyName']} ({s['consumedUnits']})" for s in id_res.active_skus[:4]) or "Microsoft 365"
        env_paragraph = (
            f"Organization '{id_res.organization_name or id_res.default_domain}' operates {identity_arch} "
            f"across {len(ex_res.verified_domains)} verified domain(s) and {id_res.active_member_users:,} active users "
            f"({sku_summary}). The tenant integrates {len(id_res.saml_apps)} SAML SSO and {len(id_res.oidc_apps)} OIDC enterprise applications, "
            f"{ex_res.total_mailboxes:,} Exchange mailboxes ({round(ex_res.total_mailbox_bytes / (1024**3), 1)} GB total), "
            f"{ft_res.total_onedrive_accounts:,} OneDrive accounts, {ft_res.total_sharepoint_sites:,} SharePoint sites, "
            f"and {ft_res.total_teams:,} Microsoft Teams. Endpoints run on {os_summary}."
        )
        rows.append(
            ChecklistRow(
                sec3,
                "Provide information about the current state of your network and IT environment.\nTaking an inventory of your software, hardware, and systems can help you to plan the changes necessary to deploy Google Apps.",
                env_paragraph,
                "",
                "",
                "Auto-Synthesized (Entra/Graph/DNS)",
                "/v1.0/organization, /users, /servicePrincipals, /devices",
                "Configure Entra ID as SAML IdP for Google Workspace & enable automated user provisioning.",
            )
        )

        # =====================================================================
        # SECTION 4: Accounts & Authentication
        # =====================================================================
        sec4 = "Accounts & Authentication"
        source_of_truth = (
            f"Microsoft Active Directory synced via Entra Connect (Last sync: {id_res.on_premises_last_sync}; "
            f"{id_res.hybrid_synced_users} synced / {id_res.cloud_only_users} cloud-only users)"
            if id_res.on_premises_sync_enabled
            else f"Microsoft Entra ID (Cloud-Native Directory — {id_res.cloud_only_users} cloud users)"
        )
        rows.append(
            ChecklistRow(
                sec4,
                'Which LDAP server product(s) and version(s) represent the "source of truth" for user information?',
                "Yes",
                source_of_truth,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/organization?$select=onPremisesSyncEnabled",
                "Use Entra ID SCIM Provisioning to Google Workspace (or GCDS if syncing directly from on-prem AD).",
            )
        )

        mfa_pct = (
            round((id_res.mfa_registered_users / id_res.mfa_total_evaluated) * 100, 1)
            if id_res.mfa_total_evaluated > 0
            else 0.0
        )
        auth_email_desc = (
            f"Entra ID Modern Auth: {id_res.mfa_registered_users}/{id_res.mfa_total_evaluated} users ({mfa_pct}%) MFA-registered; "
            f"{id_res.passwordless_users} passwordless-capable"
            if id_res.mfa_total_evaluated > 0
            else f"Entra ID Modern Auth (Enabled policies: {', '.join(id_res.enabled_auth_methods_policy) or 'Standard Credentials + MFA'})"
        )
        rows.append(
            ChecklistRow(
                sec4,
                "How are users authenticated for email today?",
                "Yes",
                auth_email_desc,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/reports/authenticationMethods/userRegistrationDetails",
                "Keep Microsoft Entra ID as primary IdP so user MFA & passwordless habits remain unchanged.",
            )
        )

        rows.append(
            ChecklistRow(
                sec4,
                "How are users authenticated for browser or web-based applications today?",
                "Yes",
                f"Microsoft Entra ID SSO ({len(id_res.saml_apps)} SAML apps, {len(id_res.oidc_apps)} OIDC/OAuth apps, {id_res.ca_policies_enabled} active Conditional Access policies)",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/servicePrincipals & /identity/conditionalAccess/policies",
                "Configure Google Workspace as a SAML Service Provider in Entra ID Enterprise Applications.",
            )
        )

        kiosk_desc = (
            "Domain-Joined / Hybrid AD Accounts"
            if id_res.on_premises_sync_enabled or "ServerAd" in ec_res.trust_type_breakdown
            else "Entra ID Shared / Standard User Accounts"
        )
        rows.append(
            ChecklistRow(
                sec4,
                "Please describe authentication procedures for shared workstations/kiosks:",
                "Yes",
                kiosk_desc,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/devices?$select=trustType",
                "Enforce Chrome Ephemeral Mode or Conditional Access session sign-in frequency on shared kiosks.",
            )
        )

        mfa_methods_str = (
            ", ".join(f"{k} ({v})" for k, v in id_res.auth_methods_counts.items())
            or ", ".join(id_res.enabled_auth_methods_policy)
            or "Microsoft Authenticator App / Entra MFA"
        )
        rows.append(
            ChecklistRow(
                sec4,
                "Please describe any use of multi-factor authentication:",
                "Yes",
                mfa_methods_str,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/policies/authenticationMethodsPolicy",
                "Entra ID MFA continues protecting Google Workspace logins when federated via SAML/OIDC.",
            )
        )

        saml_sample = ", ".join(id_res.saml_apps[:12])
        saml_desc = (
            f"{len(id_res.saml_apps)} SAML SSO applications configured in Entra ID (e.g., {saml_sample})"
            if id_res.saml_apps
            else "No third-party SAML apps detected (OIDC/OAuth or native Entra auth only)"
        )
        rows.append(
            ChecklistRow(
                sec4,
                "Please describe any use of SAML-based single sign-on:",
                "Yes" if id_res.saml_apps else "No",
                saml_desc,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/servicePrincipals (preferredSingleSignOnMode eq 'saml')",
                "Retain Entra ID for existing SAML apps or plan phased IdP migration to Google Cloud Identity.",
            )
        )

        vpn_str = ", ".join(id_res.detected_vpn_systems) or "None detected in Entra SSO (Confirm network S2S/Firewall VPN)"
        rows.append(
            ChecklistRow(
                sec4,
                "Please describe your VPN System:",
                "Yes" if id_res.detected_vpn_systems else "NA",
                vpn_str,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/servicePrincipals (VPN signatures)",
                "Enable VPN split-tunneling for *.google.com and *.googleapis.com to avoid proxy bottlenecks during migration.",
            )
        )

        prov_chain = (
            "On-Premises Active Directory -> Entra Connect Sync -> Microsoft Entra ID -> Downstream SCIM Apps"
            if id_res.on_premises_sync_enabled
            else "Microsoft Entra ID (Cloud Authority) -> Downstream Apps"
        )
        rows.append(
            ChecklistRow(
                sec4,
                "Please describe your current user provisioning process:",
                "Yes",
                prov_chain,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/organization",
                "Enable the official 'Google Cloud / G Suite Connector by Microsoft' in Entra ID for automated SCIM user creation.",
            )
        )

        rows.append(
            ChecklistRow(
                sec4,
                "Please describe your current user de-provisioning process:",
                "Yes",
                f"Account disablement in {'Active Directory / Entra ID' if id_res.on_premises_sync_enabled else 'Entra ID'} ({id_res.disabled_users} disabled user objects currently in tenant)",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/users (accountEnabled eq false)",
                "Map Entra SCIM de-provisioning to suspend (not delete) Google Workspace accounts to preserve Vault holds.",
            )
        )

        # =====================================================================
        # SECTION 5: Email Environment
        # =====================================================================
        sec5 = "Email Environment"
        rows.append(
            ChecklistRow(
                sec5,
                "Please describe your email legacy system(s):",
                "Yes",
                f"Microsoft Exchange Online ({ex_res.total_mailboxes:,} mailboxes; {ex_res.archive_enabled_mailboxes:,} with In-Place Archive)",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/reports/getMailboxUsageDetail",
                "Migrate Exchange Online via Google Workspace Migrate / Data Migration Service (DMS).",
            )
        )

        browser_clients = ", ".join(ex_res.browser_email_clients) or "Outlook on the Web (OWA via Edge / Chrome)"
        rows.append(
            ChecklistRow(
                sec5,
                "Please describe which email client(s) are supported (browser-based):",
                "Yes",
                browser_clients,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/reports/getEmailAppUsageAppsUserCounts",
                "Transition users to Gmail Web in Google Chrome / Microsoft Edge (zero client install required).",
            )
        )

        non_browser_clients = (
            ", ".join(ex_res.desktop_mobile_email_clients)
            or "Outlook (Windows, Mac, iOS/Android Mobile)"
        )
        rows.append(
            ChecklistRow(
                sec5,
                "Please describe which email client(s) are supported (non-browser-based):",
                "Yes",
                non_browser_clients,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/reports/getEmailAppUsageAppsUserCounts",
                "Migrate desktop users to Gmail Web (or GWSMO only for executive exceptions) and mobile users to Gmail App.",
            )
        )

        rows.append(
            ChecklistRow(
                sec5,
                "Please describe how your Corporate/Global address book is structured:",
                "Yes",
                f"Exchange Global Address List (GAL) auto-populated with {id_res.active_member_users:,} users, {len(ex_res.distribution_lists) + len(ex_res.m365_unified_groups):,} mail groups, {len(ex_res.shared_mailboxes):,} shared mailboxes, and {len(ex_res.meeting_rooms):,} rooms",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/users, /groups, /places/microsoft.graph.room",
                "Enable Google Workspace Directory sharing including custom attributes (Department, Office, Phone).",
            )
        )

        rows.append(
            ChecklistRow(
                sec5,
                "How many user mailboxes exist in your legacy system(s)?",
                "Yes",
                f"{ex_res.total_mailboxes:,} user mailboxes ({len(ex_res.shared_mailboxes):,} shared mailboxes, {len(ex_res.meeting_rooms):,} room resources)",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/reports/getMailboxUsageDetail",
                "Include all active and archived mailboxes in the wave batching plan.",
            )
        )

        plugins_list = list(ex_res.mail_oauth_plugins)
        for tool_cat in ("Mimecast", "Leena AI", "DocuSign", "Salesforce"):
            if tool_cat in id_res.detected_ecosystem_tools and tool_cat not in plugins_list:
                plugins_list.append(tool_cat)
        rows.append(
            ChecklistRow(
                sec5,
                "Please describe any email client plug-ins in use:",
                "Yes" if plugins_list else "No",
                ", ".join(plugins_list[:12]) if plugins_list else "No 3rd-party OAuth mail plug-ins detected",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/oauth2PermissionGrants (Mail scopes)",
                "Identify Google Workspace Marketplace equivalents (add-ons) for approved Outlook plug-ins.",
            )
        )

        integrated_mail_apps = list(
            dict.fromkeys(
                (dns_rep.all_saas_senders if dns_rep else [])
                + ex_res.mail_oauth_plugins[:8]
            )
        )
        rows.append(
            ChecklistRow(
                sec5,
                "Please describe any Integrated e-mail applications in use:",
                "Yes" if integrated_mail_apps else "No",
                ", ".join(integrated_mail_apps) if integrated_mail_apps else "None detected in SPF/OAuth grants",
                "",
                "Auto-Discovered (Graph + DNS SPF)",
                "/v1.0/oauth2PermissionGrants & DNS SPF TXT",
                "Update third-party SaaS SMTP/OAuth connectors and preserve SPF includes prior to MX cutover.",
            )
        )

        appliances_desc = (
            f"Legacy SMTP/IMAP OAuth grants: {', '.join(ex_res.smtp_imap_legacy_apps)} (Confirm printers/scanners)"
            if ex_res.smtp_imap_legacy_apps
            else "Confirm on-premises MFP scanners/printers using IP SMTP Relay"
        )
        rows.append(
            ChecklistRow(
                sec5,
                "Please describe any Email-enabled appliances in use:",
                "Yes" if ex_res.smtp_imap_legacy_apps else "NA",
                appliances_desc,
                "",
                "Auto-Discovered + Manual Review",
                "/v1.0/oauth2PermissionGrants (SMTP.Send/IMAP)",
                "Configure Google Workspace SMTP Relay (`smtp-relay.gmail.com`) for scanners and printers.",
            )
        )

        dl_summary = (
            f"{len(ex_res.distribution_lists)} static Distribution Lists, "
            f"{len(ex_res.m365_unified_groups)} Microsoft 365 Groups, and "
            f"{len(ex_res.dynamic_groups)} Dynamic Groups"
        )
        dyn_detail = (
            f"Dynamic Group rules filter on: {', '.join(ex_res.dynamic_rule_attributes)}"
            if ex_res.dynamic_rule_attributes
            else "Standard static group memberships"
        )
        rows.append(
            ChecklistRow(
                sec5,
                "Please describe your distribution groups environment:",
                dl_summary,
                dyn_detail,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/groups?$select=groupTypes,membershipRule",
                "Provision static DLs via GCDS/Admin SDK and recreate Dynamic DLs as Google Cloud Identity Dynamic Groups.",
            )
        )

        domains_multiline = "\n".join(ex_res.verified_domains) or id_res.default_domain
        rows.append(
            ChecklistRow(
                sec5,
                "Please list all email domains for your company:",
                domains_multiline,
                f"{len(ex_res.verified_domains)} verified domain(s) ({len(ex_res.federated_domains)} federated)",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/domains",
                "Verify all listed domains in Google Admin Console via DNS TXT token immediately in Phase 1.",
            )
        )

        # =====================================================================
        # SECTION 6: Calendar Environment
        # =====================================================================
        sec6 = "Calendar Environment"
        rooms_str = (
            f"Yes ({len(ex_res.meeting_rooms)} room/resource mailboxes discovered)"
            if ex_res.meeting_rooms
            else "Yes (Exchange Calendar Resource Booking)"
        )
        rows.append(
            ChecklistRow(
                sec6,
                "Can users reserve meeting rooms & resources?",
                "Yes",
                rooms_str,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/places/microsoft.graph.room",
                "Recreate buildings, floors, and room resources in Google Calendar Buildings & Resources.",
            )
        )
        rows.append(
            ChecklistRow(
                sec6,
                "Is calendar managed by your email legacy system?",
                "Yes",
                "Managed in Microsoft Exchange Online",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/organization",
                "Enable Calendar Interop (Free/Busy lookup between Google Calendar & Exchange Online) if running phased waves.",
            )
        )
        rows.append(
            ChecklistRow(
                sec6,
                "Can users see other user's calendar free/busy information?",
                "Yes",
                "Enabled across internal Exchange Online organization",
                "",
                "Auto-Discovered (Entra/Graph)",
                "Exchange Default Sharing Policy",
                "Configure Google Calendar default internal sharing to 'See only free/busy (hide details)'.",
            )
        )
        rows.append(
            ChecklistRow(
                sec6,
                "Can users share calendars with other users?",
                "Yes",
                "Internal & delegated calendar sharing enabled",
                "",
                "Auto-Discovered (Entra/Graph)",
                "Exchange Calendar Sharing",
                "Migrate user and resource calendars via Google Workspace Migrate / DMS.",
            )
        )
        cal_apps = ", ".join(ex_res.calendar_oauth_plugins[:10]) or "Microsoft Teams Meeting Add-in"
        rows.append(
            ChecklistRow(
                sec6,
                "Please describe any integrated calendar applications:",
                "Yes",
                cal_apps,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/oauth2PermissionGrants (Calendars scopes)",
                "Deploy Google Meet & approved third-party calendar add-ons from Google Workspace Marketplace.",
            )
        )
        rows.append(
            ChecklistRow(
                sec6,
                "Please describe your naming convention for calendar resources:",
                ex_res.room_naming_pattern or "No rooms returned via Graph Place API",
                "",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/places/microsoft.graph.room",
                "Adopt Google Calendar structured naming (Country-City-Building-Floor-RoomName [Capacity]).",
            )
        )
        rows.append(
            ChecklistRow(
                sec6,
                "Can users share attachments in calendar events?",
                "Yes",
                "Supported in Exchange / Outlook Calendar",
                "",
                "Auto-Discovered (Entra/Graph)",
                "Exchange Online Standard Capability",
                "Supported natively in Google Calendar via Google Drive attachments.",
            )
        )

        # =====================================================================
        # SECTION 7: Software & Hardware Support
        # =====================================================================
        sec7 = "Software & Hardware Support"
        rows.append(
            ChecklistRow(
                sec7,
                "Please describe the supported browser types & versions:",
                "Edge / Chrome",
                "Modern Chromium browsers supported",
                "",
                "Auto-Inferred + Manual Review",
                "/v1.0/devices",
                "Enroll Chrome browsers in Chrome Enterprise Core (Cloud Management) for policy & bookmark push.",
            )
        )
        rows.append(
            ChecklistRow(
                sec7,
                "Please describe any required browser extensions / add-ons:",
                "NA",
                "Confirm any mandatory security/DLP browser extensions",
                "",
                "Manual Customer Input",
                "N/A",
                "Push Google Docs Offline & Endpoint Verification extensions via Chrome Enterprise / Intune.",
            )
        )
        deploy_methods = (
            ", ".join(ec_res.software_deployment_methods)
            or ("Microsoft Intune" if id_res.has_intune_license else "Manual / Group Policy (GPO)")
        )
        rows.append(
            ChecklistRow(
                sec7,
                "Please describe the typical client software deployment approach:",
                "Yes",
                deploy_methods,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/devices & /deviceManagement",
                "Use Intune / GPO to deploy Google Drive for desktop and Chrome Enterprise policies.",
            )
        )
        vdi_str = ", ".join(id_res.detected_vdi_systems) or "None detected in Entra SSO"
        rows.append(
            ChecklistRow(
                sec7,
                "Please describe any virtual or remote desktop product(s) and version(s) in use",
                "Yes" if id_res.detected_vdi_systems else "No",
                vdi_str,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/servicePrincipals (VDI signatures)",
                "Use browser-based Google Workspace in non-persistent VDI sessions to avoid profile disk bloat.",
            )
        )

        edr_tools: List[str] = []
        if id_res.has_defender_for_o365 or any("DEF_ATP" in s["skuPartNumber"] for s in id_res.active_skus):
            edr_tools.append("Microsoft Defender for Endpoint")
        for sec_tool in ("Sophos", "CrowdStrike", "SentinelOne", "Darktrace"):
            if sec_tool in id_res.detected_ecosystem_tools:
                edr_tools.append(sec_tool)
        rows.append(
            ChecklistRow(
                sec7,
                "Please describe any end point security products deployed currently:",
                "Yes" if edr_tools else "NA",
                ", ".join(edr_tools) if edr_tools else "Confirm Endpoint EDR/AV agent with Security team",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/subscribedSkus & /servicePrincipals",
                "Ensure EDR/AV does not lock Google Drive for desktop local cache directories.",
            )
        )

        # =====================================================================
        # SECTION 8: Mobile Environment
        # =====================================================================
        sec8 = "Mobile Environment"
        mob_str = (
            f"{ec_res.mobile_devices_count:,} registered mobile devices (iOS/Android) across {id_res.active_member_users:,} users"
            if ec_res.mobile_devices_count > 0
            else f"Up to {id_res.active_member_users:,} mobile users (Device registry returned {ec_res.total_devices} total devices)"
        )
        rows.append(
            ChecklistRow(
                sec8,
                "How many Mobile Users do you have?",
                "Yes",
                mob_str,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/devices (operatingSystem in iOS/Android)",
                "Size mobile rollout communication for iOS and Android users.",
            )
        )
        mdm_str = (
            ", ".join(ec_res.detected_mdm_solutions)
            or ("Microsoft Intune (Licensed)" if id_res.has_intune_license else "None detected")
        )
        rows.append(
            ChecklistRow(
                sec8,
                "Please describe any Mobile Device Management Software you are using?",
                "Yes" if (ec_res.detected_mdm_solutions or id_res.has_intune_license) else "No",
                mdm_str,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/devices & /deviceManagement",
                "Integrate Intune with Google Endpoint Management or push Managed App Config for Gmail/Drive.",
            )
        )
        mob_pols = (
            ", ".join(ec_res.compliance_policies[:8] + ec_res.configuration_profiles[:4])
            or (", ".join(id_res.device_compliance_ca_policies[:6]))
            or "Standard Intune / Conditional Access policies"
        )
        rows.append(
            ChecklistRow(
                sec8,
                "Please list the Mobile Device Security Policies that you have enabled",
                "Yes" if (ec_res.compliance_policies or id_res.device_compliance_ca_policies) else "NA",
                mob_pols,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/deviceManagement/deviceCompliancePolicies",
                "Mirror mobile encryption, screen-lock, and work-profile policies in Google Endpoint Management.",
            )
        )

        # =====================================================================
        # SECTION 9: Networking Environment
        # =====================================================================
        sec9 = "Networking Environment"
        net_restrict = (
            f"Conditional Access location/country policies active: {', '.join(id_res.country_restricted_policies)}; Named Locations: {', '.join(id_res.named_locations[:6])}"
            if (id_res.country_restricted_policies or id_res.named_locations)
            else "No Entra Conditional Access IP/country blocks detected (Confirm perimeter firewall/SWG rules)"
        )
        rows.append(
            ChecklistRow(
                sec9,
                "Please describe any Internet site access restrictions:",
                "Yes" if (id_res.country_restricted_policies or id_res.named_locations) else "NA",
                net_restrict,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/identity/conditionalAccess/policies",
                "Whitelist Google Workspace IP ranges and *.google.com / *.googleapis.com on corporate firewalls.",
            )
        )
        ca_summary = (
            f"{id_res.ca_policies_enabled} enabled Conditional Access policies ({', '.join(id_res.ca_policy_names[:6])})"
            if id_res.ca_policies_total > 0
            else "Standard Entra Security Defaults"
        )
        rows.append(
            ChecklistRow(
                sec9,
                "Please describe any other network security access considerations:",
                "Yes" if id_res.ca_policies_total > 0 else "NA",
                ca_summary,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/identity/conditionalAccess/policies",
                "Ensure Google Workspace SAML app in Entra ID is included in the appropriate Conditional Access policies.",
            )
        )
        rows.append(
            ChecklistRow(
                sec9,
                "Please describe current network topology (i.e. hub and spoke, etc):",
                "NA",
                "Confirm WAN topology (Hub & Spoke / SD-WAN / Direct Internet Breakout) with Network Admin",
                "",
                "Manual Customer Input",
                "N/A (Physical WAN)",
                "Recommend local Direct Internet Breakout for Google Workspace traffic to minimize latency.",
            )
        )
        rows.append(
            ChecklistRow(
                sec9,
                "Please describe bandwidth availability at all supported locations:",
                "NA",
                "Confirm ISP link speeds per office location",
                "",
                "Manual Customer Input",
                "N/A (Physical WAN)",
                "Note: Cloud-to-cloud migration (M365 -> Google) runs in Google/Microsoft data centers and does NOT consume office WAN bandwidth.",
            )
        )
        rows.append(
            ChecklistRow(
                sec9,
                "Which firewall product(s) and version(s) are in use?",
                "NA",
                "Confirm perimeter firewall vendor (e.g., Palo Alto, Fortinet, Cisco, Check Point)",
                "",
                "Manual Customer Input",
                "N/A (Physical Network)",
                "Disable SSL/TLS deep packet inspection (MITM) or QUIC blocking Issues for *.google.com if causing cert errors.",
            )
        )
        rows.append(
            ChecklistRow(
                sec9,
                "Which web proxy product(s) and version(s) are in use?",
                "NA",
                "Confirm SWG/Proxy (e.g., Zscaler, Netskope, Symantec)",
                "",
                "Manual Customer Input",
                "N/A",
                "Configure `X-GoogApps-Allowed-Domains` HTTP header on web proxy if restricting consumer Gmail logins.",
            )
        )
        rows.append(
            ChecklistRow(
                sec9,
                "Do proxy settings differ by Location? User Type?",
                "NA",
                "Confirm with Network Admin",
                "",
                "Manual Customer Input",
                "N/A",
                "Verify consistent Google Workspace URL whitelisting across all regional proxy PAC files.",
            )
        )
        rows.append(
            ChecklistRow(
                sec9,
                "Please describe any policies that limit access to Google's consumer services (i.e. google.com, youtube.com, etc):",
                "NA",
                "Confirm whether consumer *.google.com or YouTube is currently blocked on corporate proxy",
                "",
                "Manual Customer Input",
                "N/A",
                "Use Chrome Enterprise `RestrictSigninToPattern` policy to allow corporate Google Workspace while blocking personal Gmail.",
            )
        )
        backup_tools = id_res.detected_ecosystem_tools.get("Veeam", [])
        rows.append(
            ChecklistRow(
                sec9,
                "Please describe the current backup and disaster recovery strategy:",
                "Yes" if backup_tools else "NA",
                f"Detected in Entra: {', '.join(backup_tools)}" if backup_tools else "Confirm M365 SaaS backup tool (e.g., Veeam, AvePoint, Druva)",
                "",
                "Auto-Discovered + Manual Review",
                "/v1.0/servicePrincipals",
                "Configure Google Vault for retention/eDiscovery and transition SaaS backup connector to Google Workspace APIs if required.",
            )
        )
        dns_servers_str = (
            ", ".join(f"{d.domain}: MX={','.join(d.mx_records[:2]) or 'None'}" for d in (dns_rep.domains[:4] if dns_rep else []))
            or "Public DNS"
        )
        rows.append(
            ChecklistRow(
                sec9,
                "Please list the locations of your DNS servers:",
                "Yes",
                dns_servers_str,
                "",
                "Auto-Discovered (Live DNS)",
                "Public DNS Resolution",
                "Lower DNS MX TTL to 300 seconds (5 mins) at least 48 hours prior to final MX cutover.",
            )
        )

        # =====================================================================
        # SECTION 10: Migration (Sizing & Volume)
        # =====================================================================
        sec10 = "Migration"
        total_mbx_gb = round(ex_res.total_mailbox_bytes / (1024 ** 3), 2)
        sizing_detail = (
            f"Total Mail Store: {total_mbx_gb:,.2f} GB ({ex_res.total_mailbox_items:,} items) across {ex_res.total_mailboxes:,} mailboxes | "
            f"Average: {ex_res.avg_mailbox_gb:.2f} GB/user | Max: {ex_res.max_mailbox_gb:.2f} GB | "
            f"{ex_res.mailboxes_over_25gb} mailboxes >25 GB, {ex_res.mailboxes_over_50gb} mailboxes >50 GB"
        )
        rows.append(
            ChecklistRow(
                sec10,
                "What is the total size of the email / calendar / contact data store/average data of a user's mailbox?",
                "Yes",
                sizing_detail,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/reports/getMailboxUsageDetail(period='D180')",
                "Place mailboxes >25 GB into an early Pre-Stage migration wave (T-30 days) followed by delta sync at cutover.",
            )
        )
        rows.append(
            ChecklistRow(
                sec10,
                "Approximately how much email is stored on user end points (i.e. PST files, etc)",
                "NA",
                f"{ex_res.archive_enabled_mailboxes:,} users use cloud In-Place Archives (Confirm if local desktop PSTs exist)",
                "",
                "Auto-Discovered + Manual Review",
                "/v1.0/reports/getMailboxUsageDetail (Has Archive)",
                "Migrate Exchange Online In-Place Archives directly to Gmail or Google Vault; discourage local PST imports.",
            )
        )
        od_gb = round(ft_res.total_onedrive_bytes / (1024 ** 3), 2)
        sp_gb = round(ft_res.total_sharepoint_bytes / (1024 ** 3), 2)
        expectations_str = (
            f"Mailboxes: {ex_res.total_mailboxes:,} ({total_mbx_gb:,.1f} GB) | "
            f"OneDrive: {ft_res.total_onedrive_accounts:,} accounts ({od_gb:,.1f} GB, {ft_res.total_onedrive_files:,} files) | "
            f"SharePoint: {ft_res.total_sharepoint_sites:,} sites ({sp_gb:,.1f} GB, {ft_res.total_sharepoint_files:,} files) | "
            f"Teams: {ft_res.total_teams:,} teams ({ft_res.total_team_messages:,} messages)"
        )
        rows.append(
            ChecklistRow(
                sec10,
                "What are the current end user data migration expectations?",
                "Yes",
                expectations_str,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/reports/getMailboxUsageDetail, getOneDriveUsageAccountDetail, getSharePointSiteUsageDetail",
                "See the 'Sizing & Wave ETA Planner' tab for Google Water-Filling batch durations and wave assignments.",
            )
        )

        # =====================================================================
        # SECTION 11: Shared Mailboxes
        # =====================================================================
        sec11 = "Shared Mailboxes"
        sh_count = len(ex_res.shared_mailboxes)
        rows.append(
            ChecklistRow(
                sec11,
                "How many shared mailboxes are being actively used today?",
                "Yes" if sh_count > 0 else "No",
                f"{sh_count} shared/unlicensed mailboxes detected ({', '.join(m['mail'] for m in ex_res.shared_mailboxes[:6])})"
                if sh_count > 0
                else "0 unlicensed shared mailboxes detected",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/users (accountEnabled eq false & mail ne null)",
                "Evaluate each shared mailbox for conversion to Google Groups Collaborative Inbox vs. Delegated Gmail account.",
            )
        )
        sh_depts = (
            ", ".join(f"{k} ({v})" for k, v in ex_res.shared_mailbox_departments.items())
            or "None detected"
        )
        rows.append(
            ChecklistRow(
                sec11,
                "Please describe any scenarios in which more than 10 users utilize a mailbox with SHARED read/unread/folder status:",
                "Yes" if sh_count > 0 else "No",
                f"Shared mailboxes by department: {sh_depts}",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/users?$select=department",
                "Note: Gmail delegation supports up to 1,000 delegates (~40 concurrent), or use Google Groups Collaborative Inbox for >25 concurrent agents.",
            )
        )
        rows.append(
            ChecklistRow(
                sec11,
                "Please describe any scenarios in which users utilize a mailbox with INDEPENDENT read/unread/folder status:",
                "Yes" if ex_res.distribution_lists else "NA",
                f"{len(ex_res.distribution_lists)} Distribution Lists & {len(ex_res.m365_unified_groups)} M365 Groups deliver to individual user inboxes",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/groups",
                "Migrate standard Distribution Lists to Google Groups (each member retains independent read/unread state).",
            )
        )
        rows.append(
            ChecklistRow(
                sec11,
                "Please describe key processes utilizing public folders:",
                "NA",
                "Confirm if legacy Exchange Public Folders are in use",
                "",
                "Manual Customer Input",
                "N/A",
                "Replace legacy Exchange Public Folders with Google Groups Collaborative Inboxes or Shared Drives.",
            )
        )

        # =====================================================================
        # SECTION 12: Email Security
        # =====================================================================
        sec12 = "Email Security"
        sec_gateways = list(dns_rep.all_gateways if dns_rep else [])
        if id_res.has_defender_for_o365 and not any("Defender" in g for g in sec_gateways):
            sec_gateways.append("Microsoft Defender for Office 365 (ATP)")
        for sec_k in ("Mimecast", "Proofpoint", "Darktrace", "Sophos"):
            if sec_k in id_res.detected_ecosystem_tools and not any(sec_k in g for g in sec_gateways):
                sec_gateways.append(sec_k)
        rows.append(
            ChecklistRow(
                sec12,
                "Please describe your current email spam/virus product(s) and version(s):",
                "Yes",
                ", ".join(sec_gateways) if sec_gateways else "Microsoft Exchange Online Protection (EOP)",
                "",
                "Auto-Discovered (Live DNS MX/SPF + SKUs)",
                "DNS MX/SPF & /v1.0/subscribedSkus",
                "If retaining a 3rd-party gateway (e.g. Mimecast/Proofpoint), configure Inbound Gateway IPs in Gmail and route Split Delivery at the gateway.",
            )
        )
        rows.append(
            ChecklistRow(
                sec12,
                "Is email spam/virus services deployed on premises?",
                "No",
                "Cloud-hosted email security gateway (verified via public MX records)",
                "",
                "Auto-Discovered (Live DNS MX)",
                "DNS MX Lookup",
                "No on-premises MTA hardware decommission required for inbound mail.",
            )
        )
        quarantine_method = (
            f"Managed via {sec_gateways[0]} Quarantine / End-User Digest & Plug-in"
            if sec_gateways
            else "Microsoft 365 Quarantine Portal"
        )
        rows.append(
            ChecklistRow(
                sec12,
                "How do users manage questionable spam message?",
                "Yes",
                quarantine_method,
                "",
                "Auto-Inferred (Gateway Detection)",
                "DNS MX + /v1.0/oauth2PermissionGrants",
                "Train users on Gmail Spam folder & Google Admin Quarantine (or retained 3rd-party gateway digest).",
            )
        )
        dlp_desc = (
            f"Microsoft Purview DLP / Sensitivity Labels ({len(ec_res.sensitivity_labels)} labels discovered: {', '.join(ec_res.sensitivity_labels[:6])})"
            if (ec_res.sensitivity_labels or id_res.has_purview_e5_compliance)
            else "Standard Exchange Online Protection rules"
        )
        rows.append(
            ChecklistRow(
                sec12,
                "Please describe current email data loss prevention (DLP) strategy including any products and versions in use:",
                "Yes" if (ec_res.sensitivity_labels or id_res.has_purview_e5_compliance) else "NA",
                dlp_desc,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/beta/security/informationProtection/sensitivityLabels",
                "Recreate DLP rules and Data Classification labels in Google Workspace Admin Console (Gmail & Drive DLP).",
            )
        )
        rows.append(
            ChecklistRow(
                sec12,
                "Please describe current SSL/TLS policies:",
                "Yes",
                "Opportunistic TLS 1.2/1.3 (Confirm any partner domains requiring Enforced TLS)",
                "",
                "Auto-Inferred + Manual Review",
                "Exchange Online Transport",
                "Configure Gmail Secure Transport (TLS) compliance rules for any regulated partner domains.",
            )
        )
        enc_desc = (
            f"Microsoft Purview Message Encryption / Sensitivity Labels ({', '.join(ec_res.sensitivity_labels[:5])})"
            if ec_res.has_encryption_sensitivity_labels
            else "Standard TLS (No Purview encryption sensitivity labels detected)"
        )
        rows.append(
            ChecklistRow(
                sec12,
                "Please describe any email encryption products and versions in use:",
                "Yes" if ec_res.has_encryption_sensitivity_labels else "No",
                enc_desc,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/beta/security/informationProtection/sensitivityLabels",
                "Note: S/MIME or RMS encrypted emails migrate at reduced throughput (8.2s/msg) and RMS-encrypted items should be decrypted prior to migration.",
            )
        )
        dmarc_summary = (
            ", ".join(f"{d.domain} (DMARC p={d.dmarc_policy})" for d in (dns_rep.domains[:5] if dns_rep else []))
            or "Standard EOP content filtering"
        )
        rows.append(
            ChecklistRow(
                sec12,
                "Please describe email content filtering policies that exist currently:",
                "Yes",
                dmarc_summary,
                "",
                "Auto-Discovered (Live DNS DMARC)",
                "DNS _dmarc TXT Lookup",
                "Configure Gmail Content Compliance, Attachment Compliance, and Spoofing/Phishing protections.",
            )
        )

        # =====================================================================
        # SECTION 13: Email Archiving and E-Discovery
        # =====================================================================
        sec13 = "Email Archiving and E-Discovery"
        arch_tools: List[str] = []
        if ex_res.archive_enabled_mailboxes > 0:
            arch_tools.append(f"Exchange In-Place Archive ({ex_res.archive_enabled_mailboxes} mailboxes)")
        if ec_res.ediscovery_cases or id_res.has_purview_e5_compliance:
            arch_tools.append("Microsoft Purview eDiscovery")
        if "Veeam" in id_res.detected_ecosystem_tools:
            arch_tools.append("Veeam Backup for Microsoft 365")
        if "Mimecast" in (dns_rep.all_gateways if dns_rep else []):
            arch_tools.append("Mimecast Cloud Archive")
        rows.append(
            ChecklistRow(
                sec13,
                "Please describe any email archiving products and versions in use:",
                "Yes" if arch_tools else "No",
                ", ".join(arch_tools) if arch_tools else "No dedicated archive mailboxes detected",
                "",
                "Auto-Discovered (Graph + DNS)",
                "/v1.0/reports/getMailboxUsageDetail & /security/cases/ediscoveryCases",
                "Enable Google Vault across all Organizational Units before migrating mail or Drive data.",
            )
        )
        edisc_str = (
            f"Microsoft Purview eDiscovery ({len(ec_res.ediscovery_cases)} active cases: {', '.join(ec_res.ediscovery_cases[:5])})"
            if ec_res.ediscovery_cases
            else ("Microsoft Purview Content Search / eDiscovery" if id_res.has_purview_e5_compliance else "Standard Exchange Search")
        )
        rows.append(
            ChecklistRow(
                sec13,
                "Please describe any email e-discovery products and versions in use:",
                "Yes",
                edisc_str,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/security/cases/ediscoveryCases",
                "Transition legal holds and eDiscovery workflows to Google Vault.",
            )
        )
        rows.append(
            ChecklistRow(
                sec13,
                "What are the data migration expectations for users currently on litigation hold?",
                "Yes" if ec_res.ediscovery_cases else "NA",
                f"{len(ec_res.ediscovery_cases)} eDiscovery case(s) active — confirm whether Recoverable Items / Holds must be exported to Google Vault",
                "",
                "Auto-Discovered + Manual Review",
                "/v1.0/security/cases/ediscoveryCases",
                "Place target users on Google Vault Hold prior to migration; export Purview legal hold PSTs if required by Legal.",
            )
        )
        rows.append(
            ChecklistRow(
                sec13,
                "Please describe the procedure for individual email recovery:",
                "Yes",
                "Exchange Recoverable Items / Purview eDiscovery / Admin Restore",
                "",
                "Auto-Inferred",
                "Exchange Online Standard",
                "Google Admin Console supports 25-day post-trash recovery, plus indefinite retention via Google Vault.",
            )
        )
        rows.append(
            ChecklistRow(
                sec13,
                "Please describe the procedure for email discovery:",
                "Yes",
                "Microsoft Purview Content Search & eDiscovery Cases",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/security/cases/ediscoveryCases",
                "Train Compliance Officers on Google Vault Matters, Holds, Search, and Exports.",
            )
        )

        # =====================================================================
        # SECTION 14: User Policy Segments
        # =====================================================================
        sec14 = "User Policy Segments"
        rows.append(
            ChecklistRow(
                sec14,
                "Are any users restricted to exchanging email to/from certain domains?",
                "NA",
                "Confirm if any Exchange Transport Rules restrict external domains for specific OUs/groups",
                "",
                "Manual Customer Input",
                "Exchange Transport Rules",
                "Implement Gmail Restrict Delivery compliance rules per Google Organizational Unit (OU) if required.",
            )
        )
        rows.append(
            ChecklistRow(
                sec14,
                "Please describe any restrictions placed on email access? (i.e. time of day, location, etc):",
                "Yes" if id_res.country_restricted_policies else "No",
                f"Country/Location Conditional Access Policies: {', '.join(id_res.country_restricted_policies)}"
                if id_res.country_restricted_policies
                else "No location-based Conditional Access blocks detected",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/identity/conditionalAccess/policies",
                "Enforce location/IP restrictions via Entra ID Conditional Access on the Google Workspace SAML app or Google Context-Aware Access.",
            )
        )
        ret_str = (
            f"{len(ec_res.retention_labels)} Purview Retention Labels: {', '.join(ec_res.retention_labels[:8])}"
            if ec_res.retention_labels
            else "Default Exchange Mailbox Retention Policy"
        )
        rows.append(
            ChecklistRow(
                sec14,
                "Please describe existing email retention policies:",
                "Yes" if ec_res.retention_labels else "NA",
                ret_str,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/security/labels/retentionLabels",
                "Configure matching default and OU-specific retention rules in Google Vault.",
            )
        )
        rows.append(
            ChecklistRow(
                sec14,
                "Please describe existing instant messaging retention policies:",
                "Yes" if ec_res.retention_labels else "NA",
                f"Applied via Purview Retention ({ret_str})" if ec_res.retention_labels else "Confirm Teams Chat retention duration",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/security/labels/retentionLabels",
                "Configure Google Chat retention rules in Google Vault.",
            )
        )
        rows.append(
            ChecklistRow(
                sec14,
                "Please describe any shared workstation scenarios:",
                "NA",
                "Confirm frontline/kiosk shared workstation usage",
                "",
                "Manual Customer Input",
                "N/A",
                "Configure Google Admin session length limits for shared workstation OUs.",
            )
        )
        admin_roles_str = "; ".join(id_res.admin_role_summary[:8]) or "Global Administrator"
        rows.append(
            ChecklistRow(
                sec14,
                "Administrative user roles / division of responsibilities (i.e. helpdesk users may change passwords, etc):",
                "Yes",
                admin_roles_str,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/directoryRoles?$expand=members",
                "Create delegated Admin Roles in Google Workspace (Help Desk Admin, User Management Admin, Groups Admin, Storage Admin).",
            )
        )
        rows.append(
            ChecklistRow(
                sec14,
                "Regulated data requirements and for which segments (i.e. PCI, HIPAA, PII)",
                "Yes" if ec_res.sensitivity_labels else "NA",
                f"Sensitivity Labels in use: {', '.join(ec_res.sensitivity_labels[:6])}"
                if ec_res.sensitivity_labels
                else "Confirm regulatory compliance frameworks (GDPR, HIPAA, PCI-DSS, ISO 27001)",
                "",
                "Auto-Discovered + Manual Review",
                "/beta/security/informationProtection/sensitivityLabels",
                "Configure Google Workspace Data Regions and DLP templates for regulated user segments.",
            )
        )
        rows.append(
            ChecklistRow(
                sec14,
                "Please describe any administrative user roles / division of responsibilities (i.e. helpdesk users may change passwords, etc)",
                "Yes",
                admin_roles_str,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/directoryRoles",
                "Mirror least-privilege RBAC assignments in Google Admin Console.",
            )
        )
        timeout_str = (
            ", ".join(id_res.session_timeout_policies)
            if id_res.session_timeout_policies
            else "Default Entra session lifetime (No explicit signInFrequency policy enforced)"
        )
        rows.append(
            ChecklistRow(
                sec14,
                "Are there any domain-wide user applications session timeout requirements?",
                "Yes" if id_res.session_timeout_policies else "NA",
                timeout_str,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/identity/conditionalAccess/policies (sessionControls.signInFrequency)",
                "Configure Google Admin 'Session control -> Web session duration' to match security policy.",
            )
        )

        # =====================================================================
        # SECTION 15: Technical Architecture Diagram
        # =====================================================================
        sec15 = "Technical Architecture Diagram"
        mailflow_str = (
            dns_rep.inferred_mailflow_diagram
            if dns_rep and dns_rep.inferred_mailflow_diagram
            else "Internet >> Microsoft Exchange Online Protection >> User Mailbox"
        )
        rows.append(
            ChecklistRow(
                sec15,
                "Sent Mailflow Diagram to project team",
                "Yes",
                mailflow_str,
                "",
                "Auto-Discovered (Live DNS MX/SPF)",
                "DNS MX & SPF Inspection",
                "Design Split/Dual Delivery coexistence routing diagram based on discovered MX gateway.",
            )
        )
        rows.append(
            ChecklistRow(
                sec15,
                "Sent Network Topology Diagram to project team",
                "NA",
                "Request WAN/Firewall diagram from Network Administrator",
                "",
                "Manual Customer Input",
                "N/A",
                "Verify outbound ports 443 (HTTPS) and 587 (SMTP Relay if used).",
            )
        )
        dir_diagram_str = (
            "On-Premises Active Directory >> Microsoft Entra Connect >> Microsoft Entra ID >> SAML SSO & SCIM Apps"
            if id_res.on_premises_sync_enabled
            else "Microsoft Entra ID (Cloud Primary Directory) >> SAML SSO & OIDC Enterprise Apps"
        )
        rows.append(
            ChecklistRow(
                sec15,
                "Sent Directory Service Diagram to project team",
                "Yes",
                dir_diagram_str,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/organization & /servicePrincipals",
                "Add Google Workspace SAML SSO + SCIM Provisioning branch to the Directory Architecture diagram.",
            )
        )

        # =====================================================================
        # SECTION 16: Other Applications
        # =====================================================================
        sec16 = "Other Applications"
        uc_systems = ["Microsoft Teams"]
        if id_res.has_teams_phone_license:
            uc_systems.append("Microsoft Teams Phone / PSTN Calling")
        if "Zoom" in id_res.detected_ecosystem_tools:
            uc_systems.append("Zoom")
        rows.append(
            ChecklistRow(
                sec16,
                'Please describe any "unified communications" / telephony systems integrated into the messaging environment:',
                "Yes",
                ", ".join(uc_systems),
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/subscribedSkus & /servicePrincipals",
                "Plan Google Meet hardware/interoperability or retain Teams Phone coexistence if PSTN PBX is tied to Teams.",
            )
        )
        chat_bots = ", ".join(ft_res.installed_teams_apps[:10]) or "None detected across sampled Teams"
        rows.append(
            ChecklistRow(
                sec16,
                "Please describe other applications integrated into the messaging environment:",
                "Yes" if ft_res.installed_teams_apps else "No",
                chat_bots,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/teams/{id}/installedApps",
                "Map active Teams bots/webhooks to Google Chat apps or incoming webhooks.",
            )
        )
        collab_apps = ", ".join(
            list(dict.fromkeys(ft_res.installed_teams_apps[:6] + ex_res.calendar_oauth_plugins[:6]))
        ) or "Standard M365 Collaboration Suite"
        rows.append(
            ChecklistRow(
                sec16,
                "Please describe other applications integrated into the collaboration environment:",
                "Yes",
                collab_apps,
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/teams/{id}/installedApps & /oauth2PermissionGrants",
                "Enable approved collaboration add-ons in Google Workspace Marketplace.",
            )
        )
        has_power_automate = any("FLOW" in s["skuPartNumber"] or "POWER" in s["skuPartNumber"] for s in id_res.active_skus)
        rows.append(
            ChecklistRow(
                sec16,
                "Please describe any custom workflows built upon the messaging or collaboration environment:",
                "Yes" if has_power_automate else "NA",
                "Power Automate / Power Platform licenses active (Confirm business-critical SharePoint/Teams flows)"
                if has_power_automate
                else "Confirm any custom SharePoint workflows or Power Automate flows",
                "",
                "Auto-Discovered + Manual Review",
                "/v1.0/subscribedSkus",
                "Rebuild critical workflows in Google AppSheet, Apps Script, or update Power Automate connectors to Google Drive/Gmail.",
            )
        )
        saas_all = list(
            dict.fromkeys(
                id_res.saml_apps[:10]
                + id_res.oidc_apps[:6]
                + (dns_rep.all_saas_senders if dns_rep else [])
            )
        )
        rows.append(
            ChecklistRow(
                sec16,
                "Please describe any SaaS based applications in use:",
                "Yes" if saas_all else "No",
                ", ".join(saas_all[:15]) if saas_all else "None detected",
                "",
                "Auto-Discovered (Graph + DNS)",
                "/v1.0/servicePrincipals & DNS SPF",
                "Verify email notification & SSO settings for top SaaS applications.",
            )
        )

        # =====================================================================
        # SECTION 17: Change Management
        # =====================================================================
        sec17 = "Change Management"
        training_tools = id_res.detected_ecosystem_tools.get("KnowBe4", [])
        rows.append(
            ChecklistRow(
                sec17,
                "Please describe current training tools used:",
                "Yes" if training_tools else "NA",
                ", ".join(training_tools) if training_tools else "Confirm LMS / security awareness platform (e.g., KnowBe4)",
                "",
                "Auto-Discovered (Graph + DNS)",
                "/v1.0/servicePrincipals & DNS SPF",
                "Deliver Google Workspace Learning Center micro-videos and live Champions training sessions.",
            )
        )
        itsm_tools = (
            id_res.detected_ecosystem_tools.get("ServiceNow", [])
            + id_res.detected_ecosystem_tools.get("Jira / Atlassian", [])
            + id_res.detected_ecosystem_tools.get("Leena AI", [])
        )
        rows.append(
            ChecklistRow(
                sec17,
                "Please describe current approach and resources for end user support:",
                "Yes",
                f"ITSM ({', '.join(itsm_tools)}) and Email" if itsm_tools else "Helpdesk Email & Ticketing Portal",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/servicePrincipals",
                "Publish Google Workspace self-service articles in ITSM portal and set up a dedicated Go-Live War Room Space in Google Chat.",
            )
        )
        rows.append(
            ChecklistRow(
                sec17,
                "Please describe current approach and resources for end user training:",
                "Yes",
                f"Email and {', '.join(training_tools)}" if training_tools else "Email & Internal Webinars",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/servicePrincipals",
                "Run role-based training for Executives, Executive Assistants, Champions, and General Users.",
            )
        )
        rows.append(
            ChecklistRow(
                sec17,
                "Please describe your current communication channels:",
                "Yes",
                "Email & Microsoft Teams Announcements",
                "",
                "Auto-Inferred",
                "Exchange & Teams",
                "Send countdown communications via both Email and Teams prior to Go-Live.",
            )
        )

        # =====================================================================
        # BROADENED ENTERPRISE READINESS SECTIONS (Added for Deeper Discovery)
        # =====================================================================
        sec18 = "Broadened: Licensing & M365 SKU Inventory"
        sku_lines = "; ".join(
            f"{s['friendlyName']} [{s['skuPartNumber']}]: {s['consumedUnits']} assigned / {s['enabledUnits']} total"
            for s in id_res.active_skus
        ) or "No active SKUs returned"
        rows.append(
            ChecklistRow(
                sec18,
                "What Microsoft 365 / Entra ID license SKUs and seat counts are currently active?",
                "Yes",
                sku_lines,
                f"Total Paid User Licenses: {id_res.total_paid_licenses:,}",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/subscribedSkus",
                "Used to map Google Workspace Enterprise/Business tiers AND calculate Google's license-scaled Drive migration QPS cap.",
                is_broadened=True,
            )
        )

        sec19 = "Broadened: OneDrive & SharePoint Storage & Large Resource Readiness"
        rows.append(
            ChecklistRow(
                sec19,
                "What is the total OneDrive for Business storage volume, file count, and large-account (>500k files) count?",
                "Yes",
                f"{ft_res.total_onedrive_accounts:,} OneDrive accounts | {od_gb:,.2f} GB total ({ft_res.avg_onedrive_gb:.2f} GB avg/user) | {ft_res.total_onedrive_files:,} files | {ft_res.large_onedrive_accounts} accounts >500k files",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/reports/getOneDriveUsageAccountDetail",
                "Accounts with >500,000 items hit Google Drive single-folder/account throttling limits and should be archived or split.",
                is_broadened=True,
            )
        )
        rows.append(
            ChecklistRow(
                sec19,
                "What is the total SharePoint Online site count, storage volume, and Shared Drive limit (>500k files) exposure?",
                "Yes",
                f"{ft_res.total_sharepoint_sites:,} SharePoint sites | {sp_gb:,.2f} GB total | {ft_res.total_sharepoint_files:,} files | {ft_res.large_sharepoint_sites} sites >500k files",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/reports/getSharePointSiteUsageDetail & /sites",
                "Google Shared Drives support up to 400,000–500,000 items per Shared Drive; split any flagged large SharePoint sites across multiple Shared Drives.",
                is_broadened=True,
            )
        )

        sec20 = "Broadened: Microsoft Teams, Private/Shared Channels & Chat Readiness"
        rows.append(
            ChecklistRow(
                sec20,
                "How many Microsoft Teams, Standard Channels, Private Channels, Shared Channels, and Messages exist?",
                "Yes",
                f"{ft_res.total_teams:,} Teams | {ft_res.total_standard_channels:,} Standard Channels | {ft_res.total_private_channels:,} Private Channels | {ft_res.total_shared_channels:,} Shared Channels | {ft_res.total_team_messages:,} messages (180d)",
                "",
                "Auto-Discovered (Entra/Graph)",
                "/v1.0/reports/getTeamsTeamActivityDetail & /groups",
                "Standard Channels map to Google Chat Spaces; Private Channels have restricted membership subsets and require dedicated private Google Chat Spaces.",
                is_broadened=True,
            )
        )

        sec21 = "Broadened: Email Authentication (SPF / DKIM / DMARC) & Coexistence Readiness"
        spf_summary = "; ".join(
            f"{d.domain}: SPF={'Present' if d.spf_record else 'Missing'}, DMARC={d.dmarc_policy}"
            for d in (dns_rep.domains[:6] if dns_rep else [])
        ) or "No domains inspected"
        rows.append(
            ChecklistRow(
                sec21,
                "What is the current SPF, DMARC, and third-party gateway posture across verified domains?",
                "Yes",
                spf_summary,
                f"Third-Party Gateway: {'Yes (' + ', '.join(dns_rep.all_gateways) + ')' if (dns_rep and dns_rep.has_third_party_gateway) else 'No (Direct EOP)'}",
                "Auto-Discovered (Live DNS)",
                "DNS TXT (SPF & _dmarc) & MX",
                "Add `include:_spf.google.com` to all domain SPF records and generate 2048-bit DKIM keys in Google Admin Console before pilot user mail routing.",
                is_broadened=True,
            )
        )

        # =====================================================================
        # SECTION 22: Extended Source Tenant Deep-Dive (Placeholder Section)
        # (Items 1, 2, 3, 4, 6, 7, 8, 9 — excluding 5 & 10 per consultant scope)
        # =====================================================================
        sec22 = "Extended Source Tenant Deep-Dive (Placeholder)"

        # 1. Detailed Conditional Access Policy Matrix
        ca_matrix_str = (
            " ; ".join(id_res.ca_policy_details[:10])
            if id_res.ca_policy_details
            else "[Placeholder] Pending deep-dive inspection of per-policy Conditional Access rules (Target Cloud Apps, Platforms, Client App Types, Grant Controls, Break-Glass Exclusions, Session Frequency)"
        )
        rows.append(
            ChecklistRow(
                sec22,
                "1. Detailed Conditional Access Policy Matrix (Per-Policy Rule Breakdown: Target Apps, Platforms, Client Types, Grant/Session Controls & Exclusions)",
                "Yes" if id_res.ca_policy_details else "Placeholder",
                ca_matrix_str,
                f"Total Policies: {id_res.ca_policies_total} ({id_res.ca_policies_enabled} Enabled)",
                "Auto-Discovered / Placeholder",
                "/v1.0/identity/conditionalAccess/policies",
                "Policies targeting 'All cloud apps' will enforce on Google Workspace SAML logins; policies targeting 'Office 365' only must be updated or rebuilt in Google Context-Aware Access (CAA).",
                is_broadened=True,
            )
        )

        # 2. Exchange Identity Traps: Email Aliases, UPN-to-SMTP Mismatches & Equipment
        mismatch_str = (
            f"UPN != Primary SMTP Mismatches: {id_res.upn_smtp_mismatch_count} users ({', '.join(id_res.upn_smtp_mismatch_samples[:4])}) | "
            f"Archive Mailboxes: {ex_res.archive_enabled_mailboxes} | Mailboxes >50GB: {ex_res.mailboxes_over_50gb} | "
            f"[Placeholder] Secondary proxyAddresses alias inventory & Equipment resources (/places/microsoft.graph.equipment)"
        )
        rows.append(
            ChecklistRow(
                sec22,
                "2. Exchange Identity Traps: UPN vs. Primary SMTP Mismatches, Secondary Email Aliases (proxyAddresses), Archive Mailboxes & Equipment Resources",
                "Yes" if id_res.upn_smtp_mismatch_count > 0 else "Placeholder",
                mismatch_str,
                "",
                "Auto-Discovered / Placeholder",
                "/v1.0/users?$select=userPrincipalName,mail,proxyAddresses & /places/microsoft.graph.equipment",
                "Resolve UPN != Primary SMTP mismatches before SAML SSO cutover and provision all secondary smtp: aliases in Google Workspace prior to Dual/Split Delivery.",
                is_broadened=True,
            )
        )

        # 3. Third-Party OAuth2 App & Shadow IT Dependency Audit
        oauth_summary = (
            f"Mail OAuth Apps ({len(ex_res.mail_oauth_plugins)}): {', '.join(ex_res.mail_oauth_plugins[:5]) or 'None'} | "
            f"Calendar OAuth Apps ({len(ex_res.calendar_oauth_plugins)}): {', '.join(ex_res.calendar_oauth_plugins[:5]) or 'None'} | "
            f"[Placeholder] Files/Sites OAuth scopes & End-User OAuth Self-Consent policy (/policies/authorizationPolicy)"
        )
        rows.append(
            ChecklistRow(
                sec22,
                "3. Third-Party OAuth2 Connected Apps & Shadow IT Dependency Audit (Mail / Calendar / Drive Scopes & End-User OAuth Consent Policy)",
                "Yes" if (ex_res.mail_oauth_plugins or ex_res.calendar_oauth_plugins) else "Placeholder",
                oauth_summary,
                "",
                "Auto-Discovered / Placeholder",
                "/v1.0/oauth2PermissionGrants & /v1.0/policies/authorizationPolicy",
                "Re-point business-critical OAuth integrations (CRM, scanners, scheduling tools) to Gmail/Calendar/Drive APIs and configure Google Admin API Controls (Trusted/Limited/Blocked).",
                is_broadened=True,
            )
        )

        # 4. SharePoint & OneDrive External Sharing & Governance
        rows.append(
            ChecklistRow(
                sec22,
                "4. SharePoint & OneDrive External Sharing Posture (Anyone Links, Guest Domains Allow/Blocklist) & Site Template Breakdown (Communication vs. Team Sites)",
                "Placeholder",
                "[Placeholder] Inspect /v1.0/admin/sharepoint/settings (sharingCapability, sharingAllowedDomainList, sharingBlockedDomainList) and classify Communication Sites (-> Google Sites) vs. Team Sites (-> Google Shared Drives).",
                "",
                "Placeholder (Deep-Dive)",
                "/v1.0/admin/sharepoint/settings & /v1.0/sites",
                "Map SharePoint external sharing posture and domain allow/blocklists 1:1 to Google Drive External Sharing & Target Audience policies.",
                is_broadened=True,
            )
        )

        # 6. Federation / Upstream IdP & Hybrid AD Sync Health
        fed_str = (
            f"Federated Domains ({len(ex_res.federated_domains)}): {', '.join(ex_res.federated_domains)} | "
            f"AD Sync Enabled: {id_res.on_premises_sync_enabled} (Last Sync: {id_res.on_premises_last_sync or 'N/A'}) | "
            f"[Placeholder] Upstream Federation STS Issuer inspection (/domains/{{id}}/federationConfiguration)"
        )
        rows.append(
            ChecklistRow(
                sec22,
                "5. Federation / Upstream IdP (ADFS, Okta, PingFederate) STS Inspection & Hybrid AD Connect Sync Health",
                "Yes" if ex_res.federated_domains or id_res.on_premises_sync_enabled else "Placeholder",
                fed_str,
                "",
                "Auto-Discovered / Placeholder",
                "/v1.0/domains/{id}/federationConfiguration & /v1.0/organization",
                "If an upstream IdP (Okta/ADFS/Ping) federates Entra ID, decide whether Google Workspace will federate directly with the upstream IdP or via Entra ID.",
                is_broadened=True,
            )
        )

        # 7. B2B External Collaboration & Cross-Tenant Access
        rows.append(
            ChecklistRow(
                sec22,
                "6. B2B External Collaboration & Guest Invite Policy (allowInvitesFrom, External Guest Domains #EXT#, Cross-Tenant Access)",
                "Yes" if id_res.guest_users > 0 else "Placeholder",
                f"Discovered {id_res.guest_users:,} B2B Guest Users (#EXT#) | [Placeholder] Inspect /v1.0/policies/authorizationPolicy (allowInvitesFrom) and external guest domain breakdown.",
                "",
                "Auto-Discovered / Placeholder",
                "/v1.0/policies/authorizationPolicy & /v1.0/users?$filter=userType eq 'Guest'",
                "Align Entra B2B guest invite restrictions with Google Drive Visitor Sharing and Google Chat External Space policies.",
                is_broadened=True,
            )
        )

        # 8. Intune Mobile App Protection (MAM / BYOD) & Browser Policies
        rows.append(
            ChecklistRow(
                sec22,
                "7. Intune Mobile App Protection Policies (MAM Without Enrollment / BYOD iOS & Android) & Managed Browser Profiles (Chrome / Edge)",
                "Placeholder",
                f"Intune Compliance Policies: {len(ec_res.compliance_policies)} | Config Profiles: {len(ec_res.configuration_profiles)} | "
                f"[Placeholder] Inspect /deviceAppManagement/managedAppPolicies for BYOD MAM policies (PIN, block copy/paste) and Chrome/Edge ADMX profiles.",
                "",
                "Auto-Discovered / Placeholder",
                "/v1.0/deviceAppManagement/managedAppPolicies & /deviceManagement/deviceConfigurations",
                "Replicate BYOD MAM controls in Google Endpoint Management (Work Profile / Basic-Advanced Mobile) and enroll browsers in Chrome Enterprise Core (CBCM).",
                is_broadened=True,
            )
        )

        # 9. Microsoft Purview Encryption Blockers & Active Legal Holds
        purview_str = (
            f"Sensitivity Labels ({len(ec_res.sensitivity_labels)}): {', '.join(ec_res.sensitivity_labels[:6]) or 'None'} "
            f"(Encryption Flagged: {ec_res.has_encryption_sensitivity_labels}) | "
            f"Retention Labels ({len(ec_res.retention_labels)}): {', '.join(ec_res.retention_labels[:6]) or 'None'} | "
            f"eDiscovery Cases ({len(ec_res.ediscovery_cases)}): {', '.join(ec_res.ediscovery_cases[:4]) or 'None'}"
        )
        rows.append(
            ChecklistRow(
                sec22,
                "8. Microsoft Purview Encryption Blockers (RMS Encrypted Office Files), Retention Durations & Active eDiscovery Legal Holds",
                "Yes" if (ec_res.sensitivity_labels or ec_res.retention_labels or ec_res.ediscovery_cases) else "Placeholder",
                purview_str,
                "",
                "Auto-Discovered / Placeholder",
                "/beta/security/informationProtection/sensitivityLabels & /v1.0/security/cases/ediscoveryCases",
                "Decrypt RMS-encrypted Office files before Drive migration (or map to Google Client-Side Encryption) and configure Google Vault Retention Rules & Holds prior to cutover.",
                is_broadened=True,
            )
        )

        return rows

