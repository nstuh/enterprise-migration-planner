"""Automated Google Workspace Architecture & Migration Risk Advisor."""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

from collectors.orchestrator import TenantDiscoveryBundle


@dataclass
class ArchitectureFinding:
    """Single technical risk or architecture recommendation derived from live tenant telemetry."""

    severity: str  # "HIGH", "MEDIUM", "INFO"
    category: str
    title: str
    discovered_state: str
    recommendation: str


class RiskAdvisor:
    """Evaluates TenantDiscoveryBundle and produces actionable Google Workspace architecture findings."""

    def analyze(self, bundle: TenantDiscoveryBundle) -> List[ArchitectureFinding]:
        findings: List[ArchitectureFinding] = []
        id_res = bundle.identity
        ex_res = bundle.exchange
        ft_res = bundle.files_teams
        ec_res = bundle.endpoint_compliance
        dns_rep = ex_res.dns_report

        # 1. M365 Report Anonymization Check
        if ex_res.reports_anonymized:
            findings.append(
                ArchitectureFinding(
                    severity="HIGH",
                    category="M365 Tenant Configuration",
                    title="M365 Usage Report Usernames Are Anonymized (Concealed)",
                    discovered_state="Microsoft 365 Admin Center 'Display concealed user, group, and site names in all reports' is enabled.",
                    recommendation=(
                        "Sizing & Google Water-Filling ETAs are 100% accurate, but to export exact user UPNs in wave CSVs, "
                        "temporarily uncheck 'Display concealed user, group, and site names in all reports' under "
                        "M365 Admin Center -> Settings -> Org Settings -> Services -> Reports, then re-run discovery."
                    ),
                )
            )

        # 2. Mailflow & Third-Party Email Security Gateway
        if dns_rep and dns_rep.has_third_party_gateway:
            gws = ", ".join(dns_rep.all_gateways)
            findings.append(
                ArchitectureFinding(
                    severity="HIGH",
                    category="Mailflow & Coexistence",
                    title=f"Third-Party Email Security Gateway Detected in MX/SPF ({gws})",
                    discovered_state=f"Inferred Mailflow: {dns_rep.inferred_mailflow_diagram}",
                    recommendation=(
                        "Configure Split Delivery at the third-party gateway (or Exchange Online Dual Delivery) during phased waves. "
                        "Add the gateway's outbound IP ranges to Google Admin Console -> Apps -> Google Workspace -> Gmail -> Spam, Phishing and Malware -> Inbound Gateway "
                        "so SPF alignment passes for external senders."
                    ),
                )
            )
        else:
            findings.append(
                ArchitectureFinding(
                    severity="INFO",
                    category="Mailflow & Coexistence",
                    title="Direct Exchange Online Protection (EOP) MX Routing",
                    discovered_state=dns_rep.inferred_mailflow_diagram if dns_rep else "Direct EOP MX",
                    recommendation=(
                        "For phased wave migrations, configure an Exchange Online Outbound Connector routing pilot/wave users "
                        "to Google Workspace (via alias domain or Split Delivery) before final MX cutover to `smtp.google.com`."
                    ),
                )
            )

        # 3. Identity & Hybrid AD / SAML SSO Architecture
        if id_res.on_premises_sync_enabled or len(id_res.saml_apps) > 0:
            findings.append(
                ArchitectureFinding(
                    severity="HIGH" if len(id_res.saml_apps) >= 10 else "MEDIUM",
                    category="Identity & Single Sign-On",
                    title=f"Hybrid Identity ({'AD Sync Enabled' if id_res.on_premises_sync_enabled else 'Cloud Entra'}) & {len(id_res.saml_apps)} SAML Apps",
                    discovered_state=(
                        f"On-Prem AD Sync: {id_res.on_premises_sync_enabled} ({id_res.hybrid_synced_users} synced users); "
                        f"{len(id_res.saml_apps)} SAML SSO apps & {id_res.ca_policies_enabled} active Conditional Access policies."
                    ),
                    recommendation=(
                        "Configure Microsoft Entra ID as the SAML 2.0 Identity Provider (IdP) for Google Workspace, "
                        "and enable the 'Google Cloud / G Suite Connector by Microsoft' for automated SCIM user & group provisioning. "
                        "This preserves existing Entra MFA, Passwordless, and Conditional Access policies with zero end-user password disruption."
                    ),
                )
            )

        # 4. Heavy Mailboxes (>25 GB / >50 GB)
        if ex_res.mailboxes_over_25gb > 0:
            findings.append(
                ArchitectureFinding(
                    severity="HIGH",
                    category="Exchange Migration Sizing",
                    title=f"{ex_res.mailboxes_over_25gb} Heavy Mailboxes (>25 GB) & {ex_res.mailboxes_over_50gb} Very Heavy Mailboxes (>50 GB)",
                    discovered_state=f"Max Mailbox: {ex_res.max_mailbox_gb:.2f} GB | Average: {ex_res.avg_mailbox_gb:.2f} GB | Archives: {ex_res.archive_enabled_mailboxes}",
                    recommendation=(
                        "Gmail throttles single-user sustained IMAP/REST ingestion to ~1 message/second (~3,600 msgs/hr). "
                        "Schedule all mailboxes >25 GB into an early Pre-Stage Wave starting T-30 days before Go-Live (migrating messages older than 30 days), "
                        "followed by a fast Delta Sync pass over the cutover weekend."
                    ),
                )
            )

        # 5. Shared Mailboxes
        if len(ex_res.shared_mailboxes) > 0:
            findings.append(
                ArchitectureFinding(
                    severity="MEDIUM",
                    category="Shared Mailboxes",
                    title=f"{len(ex_res.shared_mailboxes)} Shared / Unlicensed Mailboxes Discovered",
                    discovered_state=f"Departments: {', '.join(f'{k} ({v})' for k, v in ex_res.shared_mailbox_departments.items())}",
                    recommendation=(
                        "Google Workspace offers two patterns for Exchange Shared Mailboxes:\n"
                        "1. Google Groups Collaborative Inbox (free, no license needed, supports assignment/resolved tracking, best for >15 users).\n"
                        "2. Delegated Gmail Account (requires a license if active sending/storage is needed, supports up to 40 concurrent delegates, preserves folder hierarchy)."
                    ),
                )
            )

        # 6. Dynamic Distribution Groups
        if len(ex_res.dynamic_groups) > 0:
            findings.append(
                ArchitectureFinding(
                    severity="MEDIUM",
                    category="Directory & Groups",
                    title=f"{len(ex_res.dynamic_groups)} Dynamic Membership Groups Discovered",
                    discovered_state=f"Rule attributes used: {', '.join(ex_res.dynamic_rule_attributes) or 'Custom rules'}",
                    recommendation=(
                        "Ensure SCIM/GCDS syncs the referenced user attributes (e.g., `department`, `companyName`, `officeLocation`, `country`) "
                        "to Google Workspace User Schemas, and recreate these rules using Google Cloud Identity Dynamic Groups."
                    ),
                )
            )

        # 7. Large OneDrive / SharePoint Sites (>500k files)
        if ft_res.large_onedrive_accounts > 0 or ft_res.large_sharepoint_sites > 0:
            findings.append(
                ArchitectureFinding(
                    severity="HIGH",
                    category="OneDrive & SharePoint Files",
                    title=f"Large File Containers Exceeding 500,000 Items ({ft_res.large_onedrive_accounts} OneDrives, {ft_res.large_sharepoint_sites} SharePoint Sites)",
                    discovered_state="Exceeds Google Shared Drive / folder item limit threshold (500,000 items).",
                    recommendation=(
                        "Google Shared Drives enforce a maximum limit of 400,000–500,000 items per Shared Drive. "
                        "Use a sub-folder mapping CSV to split flagged SharePoint document libraries across multiple target Google Shared Drives."
                    ),
                )
            )

        # 8. Microsoft Teams Private Channels & Bots
        if ft_res.total_private_channels > 0 or ft_res.installed_teams_apps:
            findings.append(
                ArchitectureFinding(
                    severity="INFO",
                    category="Teams & Chat Migration",
                    title=f"{ft_res.total_private_channels} Teams Private Channels & {len(ft_res.installed_teams_apps)} Third-Party Teams Apps",
                    discovered_state=f"Installed Apps: {', '.join(ft_res.installed_teams_apps[:8]) or 'None'}",
                    recommendation=(
                        "Standard Teams Channels migrate to Google Chat Spaces, while Private Channels have restricted member subsets "
                        "and must be mapped to separate restricted Google Chat Spaces."
                    ),
                )
            )

        return findings

