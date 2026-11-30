"""Devices, Intune MDM, Endpoint Security, Purview Sensitivity/Retention Labels, and eDiscovery Collector."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List

from core.graph_client import GraphClient


@dataclass
class EndpointComplianceDiscoveryResult:
    """Structured Devices, Mobile MDM, Endpoint Security, and Purview Compliance discovery output."""

    # Devices & OS Breakdown
    total_devices: int = 0
    os_breakdown: Dict[str, int] = field(default_factory=dict)
    mobile_devices_count: int = 0
    desktop_devices_count: int = 0
    trust_type_breakdown: Dict[str, int] = field(default_factory=dict)
    mdm_managed_count: int = 0
    detected_mdm_solutions: List[str] = field(default_factory=list)
    software_deployment_methods: List[str] = field(default_factory=list)

    # Intune Compliance & Configuration Policies
    compliance_policies: List[str] = field(default_factory=list)
    configuration_profiles: List[str] = field(default_factory=list)

    # Purview Compliance, DLP, Archiving, & eDiscovery
    sensitivity_labels: List[str] = field(default_factory=list)
    has_encryption_sensitivity_labels: bool = False
    retention_labels: List[str] = field(default_factory=list)
    ediscovery_cases: List[str] = field(default_factory=list)


class EndpointComplianceCollector:
    """Collects Entra Devices, Intune MDM Policies, and Purview Sensitivity/Retention/eDiscovery."""

    def __init__(self, graph: GraphClient) -> None:
        self.graph = graph

    def collect(self) -> EndpointComplianceDiscoveryResult:
        res = EndpointComplianceDiscoveryResult()

        # 1. Entra ID Devices (`/v1.0/devices`)
        devices = self.graph.get_paginated(
            "devices",
            params={
                "$select": "id,displayName,operatingSystem,operatingSystemVersion,trustType,isManaged,isCompliant,managementType,mdmAppId",
                "$top": 999,
            },
            max_pages=10,
        )
        res.total_devices = len(devices)
        os_counter: Counter[str] = Counter()
        trust_counter: Counter[str] = Counter()
        mgmt_counter: Counter[str] = Counter()

        for d in devices:
            os_name = str(d.get("operatingSystem") or "Unknown").strip()
            os_counter[os_name] += 1
            os_lower = os_name.lower()

            if any(m in os_lower for m in ("ios", "iphone", "ipad", "android")):
                res.mobile_devices_count += 1
            elif any(dt in os_lower for dt in ("windows", "mac", "linux")):
                res.desktop_devices_count += 1

            trust = str(d.get("trustType") or "").strip()
            if trust:
                trust_counter[trust] += 1

            mgmt = str(d.get("managementType") or "").strip()
            if mgmt:
                mgmt_counter[mgmt] += 1

            if d.get("isManaged") or d.get("mdmAppId"):
                res.mdm_managed_count += 1

        res.os_breakdown = dict(os_counter.most_common(10))
        res.trust_type_breakdown = dict(trust_counter.most_common(10))

        # Infer MDM & Software Deployment approaches from device trust & management telemetry
        if res.mdm_managed_count > 0 or "MDM" in mgmt_counter:
            res.detected_mdm_solutions.append("Microsoft Intune (MDM)")
            res.software_deployment_methods.append("Microsoft Intune")
        if "CoManaged" in mgmt_counter or "ConfigMgr" in mgmt_counter:
            res.software_deployment_methods.append("SCCM / Configuration Manager")
        if "ServerAd" in trust_counter:
            res.software_deployment_methods.append("Active Directory Group Policy (GPO)")

        # 2. Intune Compliance Policies & Configuration Profiles
        comp_pols = self.graph.get_paginated("deviceManagement/deviceCompliancePolicies")
        for cp in comp_pols:
            cp_name = str(cp.get("displayName") or "").strip()
            if cp_name:
                res.compliance_policies.append(cp_name)
                if "Microsoft Intune (MDM)" not in res.detected_mdm_solutions:
                    res.detected_mdm_solutions.append("Microsoft Intune (MDM)")

        cfg_profs = self.graph.get_paginated("deviceManagement/deviceConfigurations")
        for cfg in cfg_profs:
            cfg_name = str(cfg.get("displayName") or "").strip()
            if cfg_name:
                res.configuration_profiles.append(cfg_name)

        # 3. Purview Sensitivity Labels, Retention Labels, & eDiscovery Cases
        sens_labels = self.graph.get_paginated(
            "security/informationProtection/sensitivityLabels",
            api_version="beta",
            max_pages=2,
        )
        for sl in sens_labels:
            sl_name = str(sl.get("name") or sl.get("displayName") or "").strip()
            if sl_name:
                res.sensitivity_labels.append(sl_name)
                if "encrypt" in sl_name.lower() or "confidential" in sl_name.lower() or "restricted" in sl_name.lower():
                    res.has_encryption_sensitivity_labels = True

        ret_labels = self.graph.get_paginated(
            "security/labels/retentionLabels",
            api_version="v1.0",
            max_pages=2,
        )
        for rl in ret_labels:
            rl_name = str(rl.get("displayName") or "").strip()
            retention_days = rl.get("retentionDuration")
            if rl_name:
                res.retention_labels.append(rl_name)

        edisc_cases = self.graph.get_paginated(
            "security/cases/ediscoveryCases",
            api_version="v1.0",
            max_pages=2,
        )
        for ec in edisc_cases:
            ec_name = str(ec.get("displayName") or "").strip()
            ec_status = str(ec.get("status") or "")
            if ec_name:
                res.ediscovery_cases.append(f"{ec_name} ({ec_status})")

        return res

