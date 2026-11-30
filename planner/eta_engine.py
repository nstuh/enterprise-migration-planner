"""Google Migration Planner Exact ETA & Wave Batching Engine.

Implements the exact mathematical models and constants from Google's `migration-planner-4.3.2`:
1. Exchange Online Water-Filling Algorithm (`estimators/estimator.py` & `util/constants.py`)
2. License-Tier Scaled OneDrive & SharePoint QPS + 400 GB/hr Throughput Cap (`estimators/file_estimator.py`)
3. Multi-Lane Parallel Gantt Scheduling for Microsoft Teams Chat (`estimators/chat_estimator.py`)
4. Pre-Stage (90% Bulk) vs. Delta Cutover (10% Final) Wave Packer.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import List

from collectors.exchange_collector import MailboxSizingRecord
from collectors.files_teams_collector import FileResourceSizingRecord, TeamSizingRecord
from collectors.orchestrator import TenantDiscoveryBundle


# =====================================================================
# Exact Constants from Google Migration Planner 4.3.2 (`util/constants.py`)
# =====================================================================
ETA_EMAIL_GLOBAL_LIMIT = 1200
ETA_EMAIL_USER_LIMIT = 6
ETA_EMAIL_BATCH_SIZE = 1
ETA_EMAIL_BATCH_TIME = 6.0  # seconds

ETA_ENCRYPTED_EMAIL_GLOBAL_LIMIT = 100
ETA_ENCRYPTED_EMAIL_USER_LIMIT = 6
ETA_ENCRYPTED_EMAIL_BATCH_SIZE = 1
ETA_ENCRYPTED_EMAIL_BATCH_TIME = 8.2  # seconds

IPA_ETA_MULTIPLIER = 1.1  # In-Place Archive multiplier

FILES_GLOBAL_CORPUS_SIZE_LIMIT = (400 * (1024 ** 3)) // 3600  # 400 GB/hour in bytes/sec
ONEDRIVE_BASE_QPS = 4.8
SHAREPOINT_BASE_QPS = 4.4
ENCRYPTED_FILE_ETA_MULTIPLIER = 0.5

CHANNEL_QPS = 2.0
MESSAGE_QPS = 22.0
MEMBERSHIP_QPS = 75.0
BLENDED_MSG_COST_SEC = 0.75
CHANNEL_COST_SEC = 10.0
MEMBERSHIP_COST_SEC = 1.0


def format_duration_dhms(total_seconds: float) -> str:
    """Format seconds into `Xd Yh Zm` human-readable string."""
    if total_seconds <= 0:
        return "0m"
    sec = int(math.ceil(total_seconds))
    days, rem = divmod(sec, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, _ = divmod(rem, 60)
    parts: List[str] = []
    if days > 0:
        parts.append(f"{days}d")
    if hours > 0 or days > 0:
        parts.append(f"{hours}h")
    parts.append(f"{max(1, minutes) if (days == 0 and hours == 0) else minutes}m")
    return " ".join(parts)


def get_files_qps_limit(total_licenses: int, is_onedrive: bool = True) -> float:
    """Ported from `util/constants.py:get_files_global_count_limit`."""
    base_limit = ONEDRIVE_BASE_QPS if is_onedrive else SHAREPOINT_BASE_QPS
    if total_licenses <= 1000:
        multiplier = 1
    elif total_licenses <= 5000:
        multiplier = 2
    elif total_licenses <= 15000:
        multiplier = 3
    elif total_licenses <= 50000:
        multiplier = 4
    else:
        multiplier = 5
    return round(base_limit * multiplier * 0.8, 1)


def water_filling_email_eta_seconds(
    item_counts: List[int],
    encrypted: bool = False,
    is_archive: bool = False,
) -> float:
    """Exact port of Google Migration Planner's `Estimator._estimate_batch` water-filling algorithm."""
    non_zero = sorted(int(c) for c in item_counts if c and c > 0)
    if not non_zero:
        return 0.0

    global_limit = (
        ETA_ENCRYPTED_EMAIL_GLOBAL_LIMIT if encrypted else ETA_EMAIL_GLOBAL_LIMIT
    )
    user_limit = (
        ETA_ENCRYPTED_EMAIL_USER_LIMIT if encrypted else ETA_EMAIL_USER_LIMIT
    )
    batch_size = (
        ETA_ENCRYPTED_EMAIL_BATCH_SIZE if encrypted else ETA_EMAIL_BATCH_SIZE
    )
    batch_time = (
        ETA_ENCRYPTED_EMAIL_BATCH_TIME if encrypted else ETA_EMAIL_BATCH_TIME
    )

    total_time = 0.0
    migrated_items = 0
    num_users = len(non_zero)

    for idx, count in enumerate(non_zero):
        remaining_items = count - migrated_items
        if remaining_items <= 0:
            continue
        remaining_users = num_users - idx
        # Per-user concurrent request slots
        user_concurrency = min(global_limit / remaining_users, user_limit)
        # Items migrated per second per active user
        user_throughput = (user_concurrency * batch_size) / batch_time
        step_time = remaining_items / user_throughput
        total_time += step_time
        migrated_items += remaining_items

    if is_archive:
        total_time *= IPA_ETA_MULTIPLIER

    return round(total_time, 1)


def estimate_files_eta_seconds(
    total_files: int,
    total_bytes: int,
    total_licenses: int,
    is_onedrive: bool = True,
    encrypted: bool = False,
) -> float:
    """Exact port of Google Migration Planner's `FileEstimator._estimate_batch`."""
    if total_files <= 0 and total_bytes <= 0:
        return 0.0

    qps = get_files_qps_limit(total_licenses, is_onedrive=is_onedrive)
    byte_rate = float(FILES_GLOBAL_CORPUS_SIZE_LIMIT)

    if encrypted:
        qps *= ENCRYPTED_FILE_ETA_MULTIPLIER
        byte_rate *= ENCRYPTED_FILE_ETA_MULTIPLIER

    eta_by_count = total_files / qps if qps > 0 else 0.0
    eta_by_size = total_bytes / byte_rate if byte_rate > 0 else 0.0
    return round(max(eta_by_count, eta_by_size), 1)


def estimate_teams_chat_eta_seconds(
    teams: List[TeamSizingRecord],
    num_parallel: int = 10,
) -> float:
    """Exact port of Google Migration Planner's `ChatEstimator` multi-lane Gantt scheduler."""
    if not teams:
        return 0.0

    lanes = max(1, min(num_parallel, len(teams), 50))
    eff_ch_qps = CHANNEL_QPS / lanes
    eff_msg_qps = MESSAGE_QPS / lanes
    eff_mem_qps = MEMBERSHIP_QPS / lanes

    team_durations: List[float] = []
    for t in teams:
        total_ch = max(1, t.standard_channels + t.private_channels + t.shared_channels)
        t_sec = (
            (total_ch / eff_ch_qps)
            + (t.estimated_messages / eff_msg_qps)
            + ((total_ch * max(1, t.members_count)) / eff_mem_qps)
        )
        team_durations.append(t_sec)

    # Greedy multi-lane Gantt scheduling (longest-processing-time-first)
    lane_loads = [0.0] * lanes
    for dur in sorted(team_durations, reverse=True):
        min_lane_idx = min(range(lanes), key=lambda i: lane_loads[i])
        lane_loads[min_lane_idx] += dur

    return round(max(lane_loads), 1)


@dataclass
class MigrationWavePlan:
    """Single migration wave with user/resource count, volume, Pre-Stage ETA, and Delta Cutover ETA."""

    wave_number: int
    wave_name: str
    workload_type: str  # "Exchange Mailboxes", "OneDrive", "SharePoint", "Teams Chat"
    resource_count: int
    total_items: int
    total_gb: float
    full_eta_seconds: float
    prestage_eta_seconds: float  # 90% bulk pre-stage
    delta_cutover_seconds: float  # 10% weekend cutover delta
    members_preview: List[str] = field(default_factory=list)
    all_member_ids: List[str] = field(default_factory=list)

    @property
    def full_eta_formatted(self) -> str:
        return format_duration_dhms(self.full_eta_seconds)

    @property
    def prestage_eta_formatted(self) -> str:
        return format_duration_dhms(self.prestage_eta_seconds)

    @property
    def delta_eta_formatted(self) -> str:
        return format_duration_dhms(self.delta_cutover_seconds)


@dataclass
class TenantMigrationPlanSummary:
    """Overall migration sizing, QPS rates, and wave schedule across all M365 workloads."""

    total_licenses: int = 0
    onedrive_qps_limit: float = 0.0
    sharepoint_qps_limit: float = 0.0

    # Overall workload ETAs
    exchange_full_seconds: float = 0.0
    exchange_prestage_seconds: float = 0.0
    exchange_delta_seconds: float = 0.0
    onedrive_full_seconds: float = 0.0
    sharepoint_full_seconds: float = 0.0
    teams_full_seconds: float = 0.0

    waves: List[MigrationWavePlan] = field(default_factory=list)


class MigrationETAEngine:
    """Calculates Google Migration Planner ETAs and packs resources into actionable Migration Waves."""

    def build_migration_plan(
        self,
        bundle: TenantDiscoveryBundle,
        max_users_per_wave: int = 500,
        teams_parallel_lanes: int = 10,
    ) -> TenantMigrationPlanSummary:
        summary = TenantMigrationPlanSummary()
        licenses = max(bundle.identity.total_paid_licenses, bundle.identity.active_member_users, 1)
        summary.total_licenses = licenses
        summary.onedrive_qps_limit = get_files_qps_limit(licenses, is_onedrive=True)
        summary.sharepoint_qps_limit = get_files_qps_limit(licenses, is_onedrive=False)

        encrypted_flag = bundle.endpoint_compliance.has_encryption_sensitivity_labels

        # ------------------------------------------------------------------
        # 1. Exchange Online Mailboxes Sizing & Wave Packing
        # ------------------------------------------------------------------
        mailboxes: List[MailboxSizingRecord] = list(bundle.exchange.mailboxes)
        # If mailboxes have 0 items reported (e.g. brand new test tenant), assume a baseline 2,500 items (~250 MB) per mailbox for realistic wave modeling
        effective_counts = [
            (m.item_count if m.item_count > 0 else 2500) for m in mailboxes
        ]
        summary.exchange_full_seconds = water_filling_email_eta_seconds(
            effective_counts, encrypted=encrypted_flag
        )
        summary.exchange_prestage_seconds = water_filling_email_eta_seconds(
            [int(c * 0.9) for c in effective_counts], encrypted=encrypted_flag
        )
        summary.exchange_delta_seconds = water_filling_email_eta_seconds(
            [max(1, int(c * 0.1)) for c in effective_counts], encrypted=encrypted_flag
        )

        wave_num = 1
        if mailboxes:
            # Separate Heavy Mailboxes (>= 25 GB) vs Standard Mailboxes
            heavy_mbx = [m for m in mailboxes if m.storage_gb >= 25.0]
            std_mbx = [m for m in mailboxes if m.storage_gb < 25.0]

            # Wave 1: IT & Champions Pilot (first 10% or up to 50 users)
            pilot_size = min(max(1, len(std_mbx) // 10), 50, len(std_mbx))
            pilot_mbx = std_mbx[:pilot_size]
            remaining_std = std_mbx[pilot_size:]

            if pilot_mbx:
                p_counts = [m.item_count if m.item_count > 0 else 2500 for m in pilot_mbx]
                p_items = sum(m.item_count for m in pilot_mbx)
                p_gb = round(sum(m.storage_bytes for m in pilot_mbx) / (1024 ** 3), 2)
                summary.waves.append(
                    MigrationWavePlan(
                        wave_number=wave_num,
                        wave_name="Wave 1 — IT & Champions Pilot (Exchange)",
                        workload_type="Exchange Mailboxes",
                        resource_count=len(pilot_mbx),
                        total_items=p_items,
                        total_gb=p_gb,
                        full_eta_seconds=water_filling_email_eta_seconds(p_counts, encrypted=encrypted_flag),
                        prestage_eta_seconds=water_filling_email_eta_seconds([int(c * 0.9) for c in p_counts], encrypted=encrypted_flag),
                        delta_cutover_seconds=water_filling_email_eta_seconds([max(1, int(c * 0.1)) for c in p_counts], encrypted=encrypted_flag),
                        members_preview=[m.user_principal_name for m in pilot_mbx[:8]],
                        all_member_ids=[m.user_principal_name for m in pilot_mbx],
                    )
                )
                wave_num += 1

            # Standard Waves (chunked by max_users_per_wave)
            for idx in range(0, len(remaining_std), max_users_per_wave):
                chunk = remaining_std[idx : idx + max_users_per_wave]
                c_counts = [m.item_count if m.item_count > 0 else 2500 for m in chunk]
                c_items = sum(m.item_count for m in chunk)
                c_gb = round(sum(m.storage_bytes for m in chunk) / (1024 ** 3), 2)
                summary.waves.append(
                    MigrationWavePlan(
                        wave_number=wave_num,
                        wave_name=f"Wave {wave_num} — Core Mailboxes Batch {(idx // max_users_per_wave) + 1}",
                        workload_type="Exchange Mailboxes",
                        resource_count=len(chunk),
                        total_items=c_items,
                        total_gb=c_gb,
                        full_eta_seconds=water_filling_email_eta_seconds(c_counts, encrypted=encrypted_flag),
                        prestage_eta_seconds=water_filling_email_eta_seconds([int(c * 0.9) for c in c_counts], encrypted=encrypted_flag),
                        delta_cutover_seconds=water_filling_email_eta_seconds([max(1, int(c * 0.1)) for c in chunk and c_counts], encrypted=encrypted_flag),
                        members_preview=[m.user_principal_name for m in chunk[:8]],
                        all_member_ids=[m.user_principal_name for m in chunk],
                    )
                )
                wave_num += 1

            # Dedicated Heavy Mailbox Wave (>= 25 GB)
            if heavy_mbx:
                h_counts = [m.item_count if m.item_count > 0 else 150000 for m in heavy_mbx]
                h_items = sum(m.item_count for m in heavy_mbx)
                h_gb = round(sum(m.storage_bytes for m in heavy_mbx) / (1024 ** 3), 2)
                summary.waves.append(
                    MigrationWavePlan(
                        wave_number=wave_num,
                        wave_name=f"Wave {wave_num} — Heavy Mailboxes (>25 GB Early Pre-Stage)",
                        workload_type="Exchange Mailboxes",
                        resource_count=len(heavy_mbx),
                        total_items=h_items,
                        total_gb=h_gb,
                        full_eta_seconds=water_filling_email_eta_seconds(h_counts, encrypted=encrypted_flag),
                        prestage_eta_seconds=water_filling_email_eta_seconds([int(c * 0.9) for c in h_counts], encrypted=encrypted_flag),
                        delta_cutover_seconds=water_filling_email_eta_seconds([max(1, int(c * 0.1)) for c in h_counts], encrypted=encrypted_flag),
                        members_preview=[m.user_principal_name for m in heavy_mbx[:8]],
                        all_member_ids=[m.user_principal_name for m in heavy_mbx],
                    )
                )
                wave_num += 1

        # ------------------------------------------------------------------
        # 2. OneDrive for Business Wave
        # ------------------------------------------------------------------
        od_list: List[FileResourceSizingRecord] = bundle.files_teams.onedrive_accounts
        if od_list:
            od_files = bundle.files_teams.total_onedrive_files or (len(od_list) * 500)
            od_bytes = bundle.files_teams.total_onedrive_bytes
            od_full = estimate_files_eta_seconds(
                od_files, od_bytes, licenses, is_onedrive=True, encrypted=encrypted_flag
            )
            summary.onedrive_full_seconds = od_full
            summary.waves.append(
                MigrationWavePlan(
                    wave_number=wave_num,
                    wave_name=f"Wave {wave_num} — OneDrive for Business ({summary.onedrive_qps_limit} files/s QPS)",
                    workload_type="OneDrive",
                    resource_count=len(od_list),
                    total_items=bundle.files_teams.total_onedrive_files,
                    total_gb=round(od_bytes / (1024 ** 3), 2),
                    full_eta_seconds=od_full,
                    prestage_eta_seconds=round(od_full * 0.9, 1),
                    delta_cutover_seconds=round(od_full * 0.1, 1),
                    members_preview=[r.display_name for r in od_list[:8]],
                    all_member_ids=[r.resource_id for r in od_list],
                )
            )
            wave_num += 1

        # ------------------------------------------------------------------
        # 3. SharePoint Online Sites Wave
        # ------------------------------------------------------------------
        sp_list: List[FileResourceSizingRecord] = bundle.files_teams.sharepoint_sites
        if sp_list:
            sp_files = bundle.files_teams.total_sharepoint_files or (len(sp_list) * 1000)
            sp_bytes = bundle.files_teams.total_sharepoint_bytes
            sp_full = estimate_files_eta_seconds(
                sp_files, sp_bytes, licenses, is_onedrive=False, encrypted=encrypted_flag
            )
            summary.sharepoint_full_seconds = sp_full
            summary.waves.append(
                MigrationWavePlan(
                    wave_number=wave_num,
                    wave_name=f"Wave {wave_num} — SharePoint Sites -> Shared Drives ({summary.sharepoint_qps_limit} files/s QPS)",
                    workload_type="SharePoint",
                    resource_count=len(sp_list),
                    total_items=bundle.files_teams.total_sharepoint_files,
                    total_gb=round(sp_bytes / (1024 ** 3), 2),
                    full_eta_seconds=sp_full,
                    prestage_eta_seconds=round(sp_full * 0.9, 1),
                    delta_cutover_seconds=round(sp_full * 0.1, 1),
                    members_preview=[r.display_name for r in sp_list[:8]],
                    all_member_ids=[r.resource_id for r in sp_list],
                )
            )
            wave_num += 1

        # ------------------------------------------------------------------
        # 4. Microsoft Teams Channels & Messages Wave
        # ------------------------------------------------------------------
        teams_list: List[TeamSizingRecord] = bundle.files_teams.teams
        if teams_list:
            t_full = estimate_teams_chat_eta_seconds(teams_list, num_parallel=teams_parallel_lanes)
            summary.teams_full_seconds = t_full
            summary.waves.append(
                MigrationWavePlan(
                    wave_number=wave_num,
                    wave_name=f"Wave {wave_num} — Microsoft Teams Channels -> Google Chat Spaces ({teams_parallel_lanes} lanes)",
                    workload_type="Teams Chat",
                    resource_count=len(teams_list),
                    total_items=bundle.files_teams.total_team_messages,
                    total_gb=0.0,
                    full_eta_seconds=t_full,
                    prestage_eta_seconds=round(t_full * 0.9, 1),
                    delta_cutover_seconds=round(t_full * 0.1, 1),
                    members_preview=[t.team_name for t in teams_list[:8]],
                    all_member_ids=[t.team_id for t in teams_list],
                )
            )

        return summary

