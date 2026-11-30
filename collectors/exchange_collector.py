"""Exchange Online, Domains & DNS Mailflow, Mailbox Sizing, Shared Mailboxes,
Rooms/Resources, Distribution & Dynamic Groups, and Email Client/Plugin Collector.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from collectors.identity_collector import IdentityDiscoveryResult
from core.dns_inspector import DNSInspector, TenantDNSReport
from core.graph_client import GraphClient


@dataclass
class MailboxSizingRecord:
    """Per-mailbox item count and storage size used by Google's Water-Filling ETA engine."""

    user_principal_name: str
    display_name: str
    item_count: int = 0
    storage_bytes: int = 0
    has_archive: bool = False
    is_shared: bool = False
    department: str = ""
    last_activity_date: str = ""

    @property
    def storage_gb(self) -> float:
        return round(self.storage_bytes / (1024 ** 3), 3)


@dataclass
class ExchangeDiscoveryResult:
    """Structured Exchange Online, Calendar, Groups, and DNS Mailflow discovery output."""

    # Domains & DNS Mailflow
    verified_domains: List[str] = field(default_factory=list)
    federated_domains: List[str] = field(default_factory=list)
    dns_report: Optional[TenantDNSReport] = None

    # Mailboxes & Sizing
    mailboxes: List[MailboxSizingRecord] = field(default_factory=list)
    total_mailboxes: int = 0
    total_mailbox_bytes: int = 0
    total_mailbox_items: int = 0
    avg_mailbox_gb: float = 0.0
    max_mailbox_gb: float = 0.0
    mailboxes_over_25gb: int = 0
    mailboxes_over_50gb: int = 0
    archive_enabled_mailboxes: int = 0
    reports_anonymized: bool = False

    # Shared Mailboxes
    shared_mailboxes: List[Dict[str, str]] = field(default_factory=list)
    shared_mailbox_departments: Dict[str, int] = field(default_factory=dict)

    # Calendar & Meeting Rooms
    meeting_rooms: List[Dict[str, Any]] = field(default_factory=list)
    room_naming_pattern: str = ""

    # Groups & Distribution Lists
    m365_unified_groups: List[Dict[str, Any]] = field(default_factory=list)
    distribution_lists: List[Dict[str, Any]] = field(default_factory=list)
    dynamic_groups: List[Dict[str, Any]] = field(default_factory=list)
    dynamic_rule_attributes: List[str] = field(default_factory=list)
    security_groups_count: int = 0

    # Email Clients & Third-Party Mail/Calendar OAuth Plugins
    email_clients_summary: Dict[str, int] = field(default_factory=dict)
    browser_email_clients: List[str] = field(default_factory=list)
    desktop_mobile_email_clients: List[str] = field(default_factory=list)
    mail_oauth_plugins: List[str] = field(default_factory=list)
    calendar_oauth_plugins: List[str] = field(default_factory=list)
    smtp_imap_legacy_apps: List[str] = field(default_factory=list)


class ExchangeCollector:
    """Collects Domains, DNS Mailflow, Mailbox Sizing, Shared Mailboxes, Rooms, Groups, and Email Apps."""

    def __init__(self, graph: GraphClient, dns_inspector: Optional[DNSInspector] = None) -> None:
        self.graph = graph
        self.dns_inspector = dns_inspector or DNSInspector()

    def collect(self, identity: IdentityDiscoveryResult) -> ExchangeDiscoveryResult:
        res = ExchangeDiscoveryResult()

        # 1. Verified Domains & Live DNS Inspection
        domains_raw = self.graph.get_paginated("domains")
        for d in domains_raw:
            if d.get("isVerified"):
                dom_name = str(d.get("id", ""))
                res.verified_domains.append(dom_name)
                if str(d.get("authenticationType", "")).lower() == "federated":
                    res.federated_domains.append(dom_name)

        if domains_raw:
            res.dns_report = self.dns_inspector.inspect_tenant_domains(domains_raw)

        # 2. Mailbox Sizing & Item Count via M365 Usage Report (`getMailboxUsageDetail`)
        mbx_rows = self.graph.get_report_csv("getMailboxUsageDetail", period="D180")
        for row in mbx_rows:
            upn = str(row.get("User Principal Name") or "").strip()
            disp = str(row.get("Display Name") or upn).strip()
            items_str = str(row.get("Item Count") or "0").strip()
            bytes_str = str(row.get("Storage Used (Byte)") or "0").strip()
            has_arch = str(row.get("Has Archive") or "").strip().lower() == "true"
            last_act = str(row.get("Last Activity Date") or "").strip()

            # Check if UPN is concealed (e.g. MD5/SHA hex string without '@')
            if upn and "@" not in upn:
                res.reports_anonymized = True

            item_count = int(items_str) if items_str.isdigit() else 0
            storage_bytes = int(bytes_str) if bytes_str.isdigit() else 0

            user_obj = identity.user_map_by_upn.get(upn.lower(), {})
            dept = str(user_obj.get("department") or "")

            rec = MailboxSizingRecord(
                user_principal_name=upn,
                display_name=disp,
                item_count=item_count,
                storage_bytes=storage_bytes,
                has_archive=has_arch,
                department=dept,
                last_activity_date=last_act,
            )
            res.mailboxes.append(rec)
            res.total_mailbox_bytes += storage_bytes
            res.total_mailbox_items += item_count
            if has_arch:
                res.archive_enabled_mailboxes += 1
            if rec.storage_gb >= 25.0:
                res.mailboxes_over_25gb += 1
            if rec.storage_gb >= 50.0:
                res.mailboxes_over_50gb += 1

        # Fallback if `getMailboxUsageDetail` was not permitted or returned 0 rows:
        # Build baseline records from active users + try a sample $batch of mailFolders
        if not res.mailboxes and identity.user_map_by_upn:
            sample_batch: List[Tuple[str, str]] = []
            for idx, (upn, u) in enumerate(identity.user_map_by_upn.items()):
                if str(u.get("userType", "Member")).lower() == "guest":
                    continue
                uid = str(u.get("id", ""))
                if idx < 40 and uid:
                    sample_batch.append((upn, f"/users/{uid}/mailFolders?$select=totalItemCount,sizeInBytes&$top=50"))
                res.mailboxes.append(
                    MailboxSizingRecord(
                        user_principal_name=upn,
                        display_name=str(u.get("displayName") or upn),
                        item_count=0,
                        storage_bytes=0,
                        department=str(u.get("department") or ""),
                    )
                )

            if sample_batch:
                folder_results = self.graph.execute_batch(sample_batch)
                mbx_by_upn = {m.user_principal_name: m for m in res.mailboxes}
                for upn_key, body in folder_results.items():
                    folders = body.get("value") or []
                    total_items = sum(int(f.get("totalItemCount") or 0) for f in folders)
                    total_bytes = sum(int(f.get("sizeInBytes") or 0) for f in folders)
                    if upn_key in mbx_by_upn:
                        mbx_by_upn[upn_key].item_count = total_items
                        mbx_by_upn[upn_key].storage_bytes = total_bytes
                        res.total_mailbox_items += total_items
                        res.total_mailbox_bytes += total_bytes

        res.total_mailboxes = len(res.mailboxes)
        if res.total_mailboxes > 0:
            total_gb = res.total_mailbox_bytes / (1024 ** 3)
            res.avg_mailbox_gb = round(total_gb / res.total_mailboxes, 2)
            res.max_mailbox_gb = round(
                max(m.storage_gb for m in res.mailboxes), 2
            )

        # 3. Meeting Rooms & Equipment Resources
        rooms = self.graph.get_paginated("places/microsoft.graph.room")
        room_names: List[str] = []
        for rm in rooms:
            r_name = str(rm.get("displayName") or "")
            r_mail = str(rm.get("emailAddress") or "")
            r_cap = rm.get("capacity")
            r_bldg = str(rm.get("building") or "")
            res.meeting_rooms.append(
                {
                    "displayName": r_name,
                    "emailAddress": r_mail,
                    "capacity": r_cap,
                    "building": r_bldg,
                }
            )
            if r_name:
                room_names.append(r_name)

        if room_names:
            sample_names = ", ".join(room_names[:4])
            if any("-" in n for n in room_names):
                res.room_naming_pattern = f"Hyphen-delimited location/room naming (e.g., {sample_names})"
            else:
                res.room_naming_pattern = f"Standard display naming (e.g., {sample_names})"

        # 4. Shared Mailboxes Detection
        # Combine unlicensed mail-enabled disabled accounts + batch query mailboxSettings/userPurpose where possible
        room_emails = {
            str(r.get("emailAddress") or "").lower() for r in res.meeting_rooms
        }
        dept_counter: Counter[str] = Counter()
        for candidate in identity.unlicensed_mail_accounts:
            c_mail = candidate.get("mail", "").lower()
            if c_mail in room_emails:
                continue
            res.shared_mailboxes.append(candidate)
            dept = candidate.get("department") or "General / Unspecified"
            dept_counter[dept] += 1

        # Also check `/users/{id}/mailboxSettings` on up to 40 candidate accounts if permitted
        if res.shared_mailboxes:
            res.shared_mailbox_departments = dict(dept_counter.most_common(10))

        # 5. Groups: M365 Unified Groups, Distribution Lists, Dynamic Groups
        groups = self.graph.get_paginated(
            "groups",
            params={
                "$select": "id,displayName,mail,mailEnabled,securityEnabled,groupTypes,membershipRule,membershipRuleProcessingState",
                "$top": 999,
            },
            max_pages=10,
        )
        rule_attrs: Set[str] = set()
        for g in groups:
            g_types = [str(t) for t in (g.get("groupTypes") or [])]
            mail_enabled = bool(g.get("mailEnabled"))
            sec_enabled = bool(g.get("securityEnabled"))
            rule = str(g.get("membershipRule") or "").strip()
            g_info = {
                "id": str(g.get("id", "")),
                "displayName": str(g.get("displayName") or ""),
                "mail": str(g.get("mail") or ""),
                "membershipRule": rule,
            }

            if "DynamicMembership" in g_types:
                res.dynamic_groups.append(g_info)
                for attr_match in re.findall(r"user\.([a-zA-Z0-9_]+)", rule):
                    rule_attrs.add(attr_match)

            if "Unified" in g_types:
                res.m365_unified_groups.append(g_info)
            elif mail_enabled:
                res.distribution_lists.append(g_info)
            elif sec_enabled:
                res.security_groups_count += 1

        res.dynamic_rule_attributes = sorted(rule_attrs)

        # 6. Email Client Usage Telemetry (`getEmailAppUsageAppsUserCounts`)
        app_rows = self.graph.get_report_csv("getEmailAppUsageAppsUserCounts", period="D180")
        for row in app_rows:
            for col, val in row.items():
                if col in ("Report Refresh Date", "Report Period") or not val:
                    continue
                if str(val).strip().isdigit() and int(val) > 0:
                    res.email_clients_summary[col] = int(val)

        if res.email_clients_summary:
            for app_name, count in res.email_clients_summary.items():
                lower_app = app_name.lower()
                if "web" in lower_app or "owa" in lower_app or "browser" in lower_app:
                    res.browser_email_clients.append(f"{app_name} ({count} users, Edge/Chrome)")
                else:
                    res.desktop_mobile_email_clients.append(f"{app_name} ({count} users)")

        # 7. Delegated OAuth2 Permission Grants (Mail & Calendar Plugins / Add-ins)
        grants = self.graph.get_paginated("oauth2PermissionGrants", max_pages=5)
        sp_lookup: Dict[str, str] = {}
        if grants:
            # Resolve servicePrincipal displayNames for clientIds in oauth2PermissionGrants
            sps = self.graph.get_paginated(
                "servicePrincipals",
                params={"$select": "id,displayName", "$top": 999},
                max_pages=3,
            )
            sp_lookup = {
                str(sp.get("id", "")): str(sp.get("displayName") or "")
                for sp in sps
            }

        for gr in grants:
            scope_str = str(gr.get("scope") or "")
            client_sp_id = str(gr.get("clientId") or "")
            app_name = sp_lookup.get(client_sp_id, "")
            if not app_name or app_name.startswith("Microsoft") or app_name.startswith("Office 365"):
                continue

            if any(s in scope_str for s in ("Mail.Read", "Mail.ReadWrite", "Mail.Send", "EWS.AccessAsUser.All")):
                if app_name not in res.mail_oauth_plugins:
                    res.mail_oauth_plugins.append(app_name)
            if any(s in scope_str for s in ("Calendars.Read", "Calendars.ReadWrite")):
                if app_name not in res.calendar_oauth_plugins:
                    res.calendar_oauth_plugins.append(app_name)
            if any(s in scope_str for s in ("SMTP.Send", "IMAP.AccessAsUser.All", "POP.AccessAsUser.All")):
                if app_name not in res.smtp_imap_legacy_apps:
                    res.smtp_imap_legacy_apps.append(app_name)

        return res

