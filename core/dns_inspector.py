"""Live Public DNS & Mailflow Inspector for Verified Microsoft Entra Domains.

Queries MX, SPF (TXT), DMARC (_dmarc TXT), and Autodiscover records per domain using
DNS-over-HTTPS (Google/Cloudflare) with native UDP RFC-1035 and system dig fallback.
Automatically identifies:
- Inbound Email Security Gateways (Mimecast, Proofpoint, Defender/EOP, Barracuda, Cisco IronPort, Sophos, etc.)
- Outbound SPF Third-Party Senders & SaaS platforms (Salesforce, SendGrid, SAP, Zendesk, KnowBe4, etc.)
- DMARC enforcement policy (none / quarantine / reject)
- Inferred Mailflow Topology string for the Deployment Checklist.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from typing import Dict, List, Set

import requests


GATEWAY_SIGNATURES: Dict[str, List[str]] = {
    "Mimecast": ["mimecast.com", "mimecast.co.za", "mimecast-offshore.com"],
    "Proofpoint": ["pphosted.com", "proofpoint.com", "ppe-hosted.com"],
    "Microsoft Exchange Online Protection (EOP / Defender ATP)": [
        "mail.protection.outlook.com",
        "spf.protection.outlook.com",
    ],
    "Barracuda Email Security": ["barracudanetworks.com", "barracuda.com"],
    "Cisco Secure Email (IronPort)": ["iphmx.com", "ironport.com"],
    "Sophos Email Security": ["sophos.com", "reflexion.net"],
    "Trend Micro Email Security": ["trendmicro.com", "tmes.trendmicro.com"],
    "Symantec / Broadcom Email Security.cloud": ["messagelabs.com"],
    "Fortinet FortiMail": ["fortimail.com"],
    "Zix / AppRiver": ["appriver.com", "zixcorp.com"],
    "Google Workspace": ["aspmx.l.google.com", "googlemail.com", "smtp.google.com", "_spf.google.com"],
}

SAAS_SPF_SIGNATURES: Dict[str, List[str]] = {
    "Salesforce": ["_spf.salesforce.com", "cust-spf.exacttarget.com"],
    "SendGrid": ["sendgrid.net"],
    "Amazon SES": ["amazonses.com"],
    "Mailchimp / Mandrill": ["servers.mcsv.net", "spf.mandrillapp.com"],
    "HubSpot": ["spf.hubspot.com"],
    "Zendesk": ["mail.zendesk.com"],
    "ServiceNow": ["service-now.com"],
    "Freshdesk / Freshworks": ["freshdesk.com", "freshservice.com"],
    "Marketo": ["mktomail.com"],
    "KnowBe4": ["psm.knowbe4.com", "knowbe4.com"],
    "SAP Cloud": ["sap.com"],
    "DocuSign": ["docusign.net"],
}


@dataclass
class DomainDNSProfile:
    """DNS & mailflow findings for a single verified tenant domain."""

    domain: str
    is_default: bool = False
    is_initial: bool = False
    authentication_type: str = "Managed"  # Managed or Federated
    mx_records: List[str] = field(default_factory=list)
    spf_record: str = ""
    dmarc_record: str = ""
    dmarc_policy: str = "Not Configured"
    autodiscover_target: str = ""
    detected_gateways: List[str] = field(default_factory=list)
    detected_saas_senders: List[str] = field(default_factory=list)


@dataclass
class TenantDNSReport:
    """Aggregated DNS & Mailflow findings across all custom domains in the tenant."""

    domains: List[DomainDNSProfile] = field(default_factory=list)
    all_gateways: List[str] = field(default_factory=list)
    all_saas_senders: List[str] = field(default_factory=list)
    inferred_mailflow_diagram: str = ""
    has_third_party_gateway: bool = False


class DNSInspector:
    """Resolves MX, SPF, DMARC, and Autodiscover records and infers mailflow architecture."""

    def __init__(self, timeout: float = 4.0) -> None:
        self.timeout = timeout
        self.session = requests.Session()

    def query_records(self, name: str, record_type: str) -> List[str]:
        """Query DNS records (MX, TXT, CNAME, A) using DoH with dig fallback."""
        type_map = {"A": 1, "CNAME": 5, "MX": 15, "TXT": 16}
        qtype = type_map.get(record_type.upper(), 16)

        # 1. Try Google & Cloudflare DNS-over-HTTPS
        doh_endpoints = [
            f"https://dns.google/resolve?name={name}&type={qtype}",
            f"https://cloudflare-dns.com/dns-query?name={name}&type={record_type.upper()}",
        ]
        for url in doh_endpoints:
            try:
                resp = self.session.get(
                    url,
                    headers={"Accept": "application/dns-json"},
                    timeout=self.timeout,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    answers = data.get("Answer") or []
                    results: List[str] = []
                    for ans in answers:
                        if ans.get("type") == qtype or record_type.upper() == "CNAME":
                            val = str(ans.get("data", "")).strip().strip('"')
                            if val:
                                results.append(val)
                    if results:
                        return results
            except Exception:
                continue

        # 2. Fallback to system `dig` if available
        try:
            proc = subprocess.run(
                ["dig", "+short", "+time=2", "+tries=1", record_type.upper(), name],
                capture_output=True,
                text=True,
                timeout=4,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                lines = [
                    line.strip().strip('"')
                    for line in proc.stdout.splitlines()
                    if line.strip()
                ]
                return lines
        except Exception:
            pass

        return []

    def inspect_domain(
        self,
        domain_name: str,
        is_default: bool = False,
        is_initial: bool = False,
        authentication_type: str = "Managed",
    ) -> DomainDNSProfile:
        """Inspect MX, SPF, DMARC, and Autodiscover for a single domain."""
        profile = DomainDNSProfile(
            domain=domain_name,
            is_default=is_default,
            is_initial=is_initial,
            authentication_type=authentication_type,
        )

        # Skip live DNS lookup on synthetic .onmicrosoft.com if desired, or still inspect MX
        mx_raw = self.query_records(domain_name, "MX")
        profile.mx_records = [m.rstrip(".") for m in mx_raw]

        txt_raw = self.query_records(domain_name, "TXT")
        for txt in txt_raw:
            cleaned = txt.replace('" "', "")
            if "v=spf1" in cleaned.lower():
                profile.spf_record = cleaned
                break

        dmarc_raw = self.query_records(f"_dmarc.{domain_name}", "TXT")
        for dtxt in dmarc_raw:
            cleaned = dtxt.replace('" "', "")
            if "v=dmarc1" in cleaned.lower():
                profile.dmarc_record = cleaned
                match = re.search(r"p\s*=\s*([a-zA-Z]+)", cleaned, re.IGNORECASE)
                if match:
                    profile.dmarc_policy = match.group(1).lower()
                break

        autodiscover_raw = self.query_records(f"autodiscover.{domain_name}", "CNAME")
        if autodiscover_raw:
            profile.autodiscover_target = autodiscover_raw[0].rstrip(".")

        combined_corpus = (
            " ".join(profile.mx_records).lower() + " " + profile.spf_record.lower()
        )

        gateways: List[str] = []
        for gw_name, patterns in GATEWAY_SIGNATURES.items():
            if any(pat in combined_corpus for pat in patterns):
                gateways.append(gw_name)
        profile.detected_gateways = gateways

        saas: List[str] = []
        for saas_name, patterns in SAAS_SPF_SIGNATURES.items():
            if any(pat in combined_corpus for pat in patterns):
                saas.append(saas_name)
        profile.detected_saas_senders = saas

        return profile

    def inspect_tenant_domains(
        self, graph_domains: List[Dict]
    ) -> TenantDNSReport:
        """Inspect all verified domains from Graph `/v1.0/domains` and build a TenantDNSReport."""
        report = TenantDNSReport()
        gateway_set: Set[str] = set()
        saas_set: Set[str] = set()

        # Prioritize custom verified domains first, then initial .onmicrosoft.com
        sorted_domains = sorted(
            [d for d in graph_domains if d.get("isVerified", True)],
            key=lambda x: (
                not bool(x.get("isDefault")),
                bool(x.get("isInitial")),
                str(x.get("id", "")),
            ),
        )

        for d in sorted_domains[:15]:  # Cap at 15 domains for fast discovery
            dom_id = str(d.get("id", "")).strip()
            if not dom_id:
                continue
            prof = self.inspect_domain(
                domain_name=dom_id,
                is_default=bool(d.get("isDefault")),
                is_initial=bool(d.get("isInitial")),
                authentication_type=str(d.get("authenticationType", "Managed")),
            )
            report.domains.append(prof)
            gateway_set.update(prof.detected_gateways)
            saas_set.update(prof.detected_saas_senders)

        report.all_gateways = sorted(gateway_set)
        report.all_saas_senders = sorted(saas_set)

        third_party_gws = [
            g
            for g in report.all_gateways
            if not g.startswith("Microsoft") and not g.startswith("Google")
        ]
        report.has_third_party_gateway = len(third_party_gws) > 0

        if third_party_gws:
            gw_chain = " / ".join(third_party_gws)
            report.inferred_mailflow_diagram = (
                f"Internet >> {gw_chain} >> Microsoft Exchange Online (EOP / Defender ATP) >> User Mailbox"
            )
        elif any(g.startswith("Microsoft") for g in report.all_gateways):
            report.inferred_mailflow_diagram = (
                "Internet >> Microsoft Exchange Online Protection (EOP / Defender ATP) >> User Mailbox"
            )
        else:
            report.inferred_mailflow_diagram = (
                "Internet >> MX Gateway >> Exchange Online >> User Mailbox"
            )

        return report

