"""Discovery Orchestrator coordinating Identity, Exchange/DNS, Files/Teams, and Endpoint/Compliance collectors."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from collectors.endpoint_compliance_collector import (
    EndpointComplianceCollector,
    EndpointComplianceDiscoveryResult,
)
from collectors.exchange_collector import (
    ExchangeCollector,
    ExchangeDiscoveryResult,
)
from collectors.files_teams_collector import (
    FilesTeamsCollector,
    FilesTeamsDiscoveryResult,
)
from collectors.identity_collector import (
    IdentityCollector,
    IdentityDiscoveryResult,
)
from core.dns_inspector import DNSInspector
from core.graph_client import GraphClient


@dataclass
class TenantDiscoveryBundle:
    """Complete live discovery dataset for a customer Microsoft 365 / Entra ID tenant."""

    collected_at_iso: str = ""
    elapsed_seconds: float = 0.0
    api_calls_made: int = 0
    permission_warnings: List[Dict[str, str]] = field(default_factory=list)
    identity: IdentityDiscoveryResult = field(default_factory=IdentityDiscoveryResult)
    exchange: ExchangeDiscoveryResult = field(default_factory=ExchangeDiscoveryResult)
    files_teams: FilesTeamsDiscoveryResult = field(default_factory=FilesTeamsDiscoveryResult)
    endpoint_compliance: EndpointComplianceDiscoveryResult = field(
        default_factory=EndpointComplianceDiscoveryResult
    )


class DiscoveryOrchestrator:
    """Executes all 4 discovery collectors with progress reporting."""

    def __init__(self, graph_client: GraphClient) -> None:
        self.graph = graph_client
        self.dns_inspector = DNSInspector()

    def run_full_discovery(
        self,
        progress_callback: Optional[Callable[[float, str], None]] = None,
    ) -> TenantDiscoveryBundle:
        """Run full tenant discovery across Entra ID, Exchange/DNS, OneDrive/SharePoint/Teams, and Intune/Purview."""
        start_ts = time.time()

        def _notify(pct: float, msg: str) -> None:
            if progress_callback:
                progress_callback(pct, msg)

        _notify(0.05, "Step 1/4: Querying Microsoft Entra ID Organization, Users, SKUs, MFA, SAML Apps & Conditional Access...")
        id_collector = IdentityCollector(self.graph)
        identity_res = id_collector.collect()

        _notify(0.35, "Step 2/4: Querying Verified Domains, Live Public DNS (MX/SPF/DMARC), Mailboxes, Shared Mailboxes, Rooms & Groups...")
        ex_collector = ExchangeCollector(self.graph, self.dns_inspector)
        exchange_res = ex_collector.collect(identity_res)

        _notify(0.65, "Step 3/4: Querying OneDrive, SharePoint Sites, and Microsoft Teams / Channels / Bots...")
        ft_collector = FilesTeamsCollector(self.graph)
        files_teams_res = ft_collector.collect()

        _notify(0.85, "Step 4/4: Querying Entra Devices, Intune MDM Policies, and Purview Sensitivity/Retention/eDiscovery...")
        ec_collector = EndpointComplianceCollector(self.graph)
        endpoint_res = ec_collector.collect()

        elapsed = round(time.time() - start_ts, 2)
        _notify(1.0, f"Discovery completed in {elapsed}s ({self.graph.api_call_count} Graph API calls).")

        return TenantDiscoveryBundle(
            collected_at_iso=time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
            elapsed_seconds=elapsed,
            api_calls_made=self.graph.api_call_count,
            permission_warnings=list(self.graph.permission_warnings),
            identity=identity_res,
            exchange=exchange_res,
            files_teams=files_teams_res,
            endpoint_compliance=endpoint_res,
        )

