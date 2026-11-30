"""OneDrive for Business, SharePoint Online Sites, and Microsoft Teams / Channels / Bots Collector."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple

from core.graph_client import GraphClient


# Threshold from Google Migration Planner's util/constants.py
LARGE_RESOURCE_ITEM_COUNT_LIMIT = 500_000


@dataclass
class FileResourceSizingRecord:
    """Per-OneDrive or per-SharePoint site sizing record for Google's Files ETA engine."""

    resource_id: str
    display_name: str
    resource_type: str  # "OneDrive" or "SharePoint"
    file_count: int = 0
    storage_bytes: int = 0
    template_or_owner: str = ""

    @property
    def storage_gb(self) -> float:
        return round(self.storage_bytes / (1024 ** 3), 3)

    @property
    def is_large_resource(self) -> bool:
        return self.file_count > LARGE_RESOURCE_ITEM_COUNT_LIMIT


@dataclass
class TeamSizingRecord:
    """Per-Team channel & message sizing record for Google's Teams Chat ETA engine."""

    team_id: str
    team_name: str
    standard_channels: int = 1
    private_channels: int = 0
    shared_channels: int = 0
    estimated_messages: int = 0
    members_count: int = 10


@dataclass
class FilesTeamsDiscoveryResult:
    """Structured OneDrive, SharePoint, and Microsoft Teams discovery output."""

    # OneDrive
    onedrive_accounts: List[FileResourceSizingRecord] = field(default_factory=list)
    total_onedrive_accounts: int = 0
    total_onedrive_files: int = 0
    total_onedrive_bytes: int = 0
    avg_onedrive_gb: float = 0.0
    large_onedrive_accounts: int = 0

    # SharePoint
    sharepoint_sites: List[FileResourceSizingRecord] = field(default_factory=list)
    total_sharepoint_sites: int = 0
    total_sharepoint_files: int = 0
    total_sharepoint_bytes: int = 0
    large_sharepoint_sites: int = 0

    # Microsoft Teams & Collaboration Apps
    teams: List[TeamSizingRecord] = field(default_factory=list)
    total_teams: int = 0
    total_standard_channels: int = 0
    total_private_channels: int = 0
    total_shared_channels: int = 0
    total_team_messages: int = 0
    installed_teams_apps: List[str] = field(default_factory=list)


class FilesTeamsCollector:
    """Collects OneDrive, SharePoint, and Teams sizing & app integration telemetry."""

    def __init__(self, graph: GraphClient) -> None:
        self.graph = graph

    def collect(self) -> FilesTeamsDiscoveryResult:
        res = FilesTeamsDiscoveryResult()

        # 1. OneDrive Usage Report (`getOneDriveUsageAccountDetail`)
        od_rows = self.graph.get_report_csv("getOneDriveUsageAccountDetail", period="D180")
        for row in od_rows:
            owner_upn = str(row.get("Owner Principal Name") or "").strip()
            owner_disp = str(row.get("Owner Display Name") or owner_upn).strip()
            f_str = str(row.get("File Count") or "0").strip()
            b_str = str(row.get("Storage Used (Byte)") or "0").strip()
            files = int(f_str) if f_str.isdigit() else 0
            storage = int(b_str) if b_str.isdigit() else 0

            rec = FileResourceSizingRecord(
                resource_id=owner_upn,
                display_name=owner_disp,
                resource_type="OneDrive",
                file_count=files,
                storage_bytes=storage,
                template_or_owner=owner_upn,
            )
            res.onedrive_accounts.append(rec)
            res.total_onedrive_files += files
            res.total_onedrive_bytes += storage
            if rec.is_large_resource:
                res.large_onedrive_accounts += 1

        res.total_onedrive_accounts = len(res.onedrive_accounts)
        if res.total_onedrive_accounts > 0:
            res.avg_onedrive_gb = round(
                (res.total_onedrive_bytes / (1024 ** 3)) / res.total_onedrive_accounts,
                2,
            )

        # 2. SharePoint Site Usage Report (`getSharePointSiteUsageDetail`) + Live `/sites` fallback
        sp_rows = self.graph.get_report_csv("getSharePointSiteUsageDetail", period="D180")
        for row in sp_rows:
            site_id = str(row.get("Site Id") or "").strip()
            site_url = str(row.get("Site URL") or site_id).strip()
            template = str(row.get("Root Web Template") or "").strip()
            # Skip Personal OneDrive sites if included in SharePoint report
            if "personal" in template.lower() or "-my.sharepoint.com" in site_url.lower():
                continue
            f_str = str(row.get("File Count") or "0").strip()
            b_str = str(row.get("Storage Used (Byte)") or "0").strip()
            files = int(f_str) if f_str.isdigit() else 0
            storage = int(b_str) if b_str.isdigit() else 0

            rec = FileResourceSizingRecord(
                resource_id=site_id or site_url,
                display_name=site_url or f"Site ({template})",
                resource_type="SharePoint",
                file_count=files,
                storage_bytes=storage,
                template_or_owner=template,
            )
            res.sharepoint_sites.append(rec)
            res.total_sharepoint_files += files
            res.total_sharepoint_bytes += storage
            if rec.is_large_resource:
                res.large_sharepoint_sites += 1

        # Live `/sites` fallback if report was empty or concealed URLs
        if not res.sharepoint_sites:
            live_sites = self.graph.get_paginated(
                "sites",
                params={"search": "*", "$select": "id,displayName,webUrl,name", "$top": 200},
                max_pages=3,
            )
            batch_drives: List[Tuple[str, str]] = []
            site_lookup: Dict[str, Dict[str, Any]] = {}
            for s in live_sites:
                sid = str(s.get("id", ""))
                web_url = str(s.get("webUrl", ""))
                if not sid or "-my.sharepoint.com" in web_url.lower():
                    continue
                site_lookup[sid] = s
                if len(batch_drives) < 60:
                    batch_drives.append((sid, f"/sites/{sid}/drives?$select=id,name,quota"))

            drive_map = self.graph.execute_batch(batch_drives) if batch_drives else {}
            for sid, s in site_lookup.items():
                d_body = drive_map.get(sid, {})
                drives = d_body.get("value") or []
                used_bytes = sum(
                    int((d.get("quota") or {}).get("used") or 0) for d in drives
                )
                # Estimate file count if only byte quota is returned (~250 KB avg file size)
                est_files = max(1, used_bytes // (250 * 1024)) if used_bytes > 0 else 0
                rec = FileResourceSizingRecord(
                    resource_id=sid,
                    display_name=str(s.get("displayName") or s.get("webUrl") or sid),
                    resource_type="SharePoint",
                    file_count=est_files,
                    storage_bytes=used_bytes,
                    template_or_owner=str(s.get("webUrl") or ""),
                )
                res.sharepoint_sites.append(rec)
                res.total_sharepoint_files += est_files
                res.total_sharepoint_bytes += used_bytes

        res.total_sharepoint_sites = len(res.sharepoint_sites)

        # 3. Microsoft Teams Activity Report (`getTeamsTeamActivityDetail`) + Live Teams Enumeration
        team_rows = self.graph.get_report_csv("getTeamsTeamActivityDetail", period="D180")
        for row in team_rows:
            tid = str(row.get("Team Id") or "").strip()
            tname = str(row.get("Team Name") or tid).strip()
            std_ch = int(row.get("Standard Channels") or 1) if str(row.get("Standard Channels") or "").isdigit() else 1
            priv_ch = int(row.get("Private Channels") or 0) if str(row.get("Private Channels") or "").isdigit() else 0
            sh_ch = int(row.get("Shared Channels") or 0) if str(row.get("Shared Channels") or "").isdigit() else 0
            posts = int(row.get("Post Messages") or 0) if str(row.get("Post Messages") or "").isdigit() else 0
            replies = int(row.get("Reply Messages") or 0) if str(row.get("Reply Messages") or "").isdigit() else 0
            active_u = int(row.get("Active Users") or 10) if str(row.get("Active Users") or "").isdigit() else 10

            msgs = posts + replies
            trec = TeamSizingRecord(
                team_id=tid,
                team_name=tname,
                standard_channels=max(1, std_ch),
                private_channels=priv_ch,
                shared_channels=sh_ch,
                estimated_messages=msgs,
                members_count=max(1, active_u),
            )
            res.teams.append(trec)
            res.total_standard_channels += trec.standard_channels
            res.total_private_channels += trec.private_channels
            res.total_shared_channels += trec.shared_channels
            res.total_team_messages += msgs

        # Also query live Teams groups for real display names and installed 3rd-party bots/apps
        live_teams = self.graph.get_paginated(
            "groups",
            params={
                "$filter": "resourceProvisioningOptions/Any(x:x eq 'Team')",
                "$select": "id,displayName",
                "$top": 200,
            },
            max_pages=3,
        )
        if not res.teams and live_teams:
            for lt in live_teams:
                tid = str(lt.get("id", ""))
                tname = str(lt.get("displayName") or tid)
                res.teams.append(
                    TeamSizingRecord(
                        team_id=tid,
                        team_name=tname,
                        standard_channels=2,
                        private_channels=0,
                        shared_channels=0,
                        estimated_messages=150,
                        members_count=15,
                    )
                )
                res.total_standard_channels += 2
                res.total_team_messages += 150

        res.total_teams = len(res.teams)

        # Sample up to 15 Teams via $batch to inspect installed 3rd-party Teams apps / bots
        sample_app_batch: List[Tuple[str, str]] = []
        for lt in live_teams[:15]:
            tid = str(lt.get("id", ""))
            if tid:
                sample_app_batch.append(
                    (tid, f"/teams/{tid}/installedApps?$expand=teamsAppDefinition($select=displayName)")
                )

        if sample_app_batch:
            app_batches = self.graph.execute_batch(sample_app_batch)
            builtin_ignores = {
                "activity", "chat", "teams", "calendar", "calls", "files", "onedrive",
                "approvals", "tasks by planner and to do", " planner", "sharepoint",
                "wiki", "onenote", "power bi", "power automate", "forms", "stream",
                " praise", "updates", "shifts", "whiteboard", "lists", "communities",
            }
            for _tid, body in app_batches.items():
                for item in body.get("value") or []:
                    app_def = item.get("teamsAppDefinition") or {}
                    app_name = str(app_def.get("displayName") or "").strip()
                    if (
                        app_name
                        and app_name.lower() not in builtin_ignores
                        and not app_name.lower().startswith("microsoft")
                        and app_name not in res.installed_teams_apps
                    ):
                        res.installed_teams_apps.append(app_name)

        return res

