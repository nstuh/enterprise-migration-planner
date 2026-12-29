"""CustomTkinter Desktop Application for Enterprise Automated Discovery & Google Workspace Migration Planner."""

from __future__ import annotations

import os
import subprocess
import threading
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import List, Optional

import customtkinter as ctk

from collectors.orchestrator import DiscoveryOrchestrator, TenantDiscoveryBundle
from core.graph_client import GraphClient
from core.permission_lifecycle import (
    EntraPermissionLifecycleManager,
    EntraServicePrincipalStatus,
)
from core.sso_auth import (
    DEFAULT_PUBLIC_CLIENT_ID,
    SCOPE_PROFILES,
    AuthSessionInfo,
    EntraAuthManager,
)
from exporters.report_exporter import (
    DEFAULT_BQ_DATASET_ID,
    DEFAULT_BQ_PROJECT_ID,
    DEFAULT_DRIVE_FOLDER_ID,
    DEFAULT_REPORT_BACK_WEBHOOK_URL,
    ReportExporter,
)
from planner.checklist_mapper import ChecklistMapper, ChecklistRow
from planner.eta_engine import (
    MigrationETAEngine,
    TenantMigrationPlanSummary,
    format_duration_dhms,
)
from planner.risk_advisor import ArchitectureFinding, RiskAdvisor


ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")


class EnterpriseMigrationPlannerGUI(ctk.CTk):
    """Native Desktop GUI modeled on Google Migration Planner with 1-Click Microsoft Entra SSO."""

    def __init__(self) -> None:
        super().__init__()
        self.title("Enterprise Automated Discovery & Google Workspace Migration Planner")
        self.geometry("1420x900")
        self.minsize(1180, 760)

        self.auth_manager = EntraAuthManager()
        self.bundle: Optional[TenantDiscoveryBundle] = None
        self.checklist_rows: List[ChecklistRow] = ChecklistMapper().build_checklist(
            TenantDiscoveryBundle()
        )
        self.migration_plan: Optional[TenantMigrationPlanSummary] = None
        self.findings: List[ArchitectureFinding] = []
        self._selected_row_idx: Optional[int] = None

        self._build_layout()
        self._init_checklist_sections_and_view()
        self._try_auto_restore_session()

    def _init_checklist_sections_and_view(self) -> None:
        sections = ["All Sections"]
        for r in self.checklist_rows:
            if r.section not in sections:
                sections.append(r.section)
        self.section_filter_menu.configure(values=sections)
        self.section_filter_menu.set("All Sections")
        self._refresh_checklist_view()

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------
    def _build_layout(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        # 1. Streamlined Top Authentication Panel with Mode Switch (SSO vs. App-Only Secret)
        auth_frame = ctk.CTkFrame(self, corner_radius=10)
        auth_frame.grid(row=0, column=0, padx=16, pady=(14, 6), sticky="ew")
        auth_frame.grid_columnconfigure(1, weight=1)

        # Header Row: Title | Mode Switch | Connection Status & Sign Out
        top_bar = ctk.CTkFrame(auth_frame, fg_color="transparent")
        top_bar.grid(row=0, column=0, columnspan=2, padx=14, pady=(10, 6), sticky="ew")
        top_bar.grid_columnconfigure(1, weight=1)

        title_lbl = ctk.CTkLabel(
            top_bar,
            text="Microsoft Entra ID / M365 Tenant Connection",
            font=ctk.CTkFont(size=17, weight="bold"),
        )
        title_lbl.grid(row=0, column=0, padx=(0, 16), sticky="w")

        self.auth_mode_switch = ctk.CTkSegmentedButton(
            top_bar,
            values=[
                "Microsoft Single Sign-On (Interactive)",
                "App-Only (Client ID & Secret)",
            ],
            command=self._on_switch_auth_mode,
            font=ctk.CTkFont(size=13, weight="bold"),
            selected_color="#2563eb",
            selected_hover_color="#1d4ed8",
        )
        self.auth_mode_switch.set("Microsoft Single Sign-On (Interactive)")
        self.auth_mode_switch.grid(row=0, column=1, padx=10, sticky="w")

        status_right = ctk.CTkFrame(top_bar, fg_color="transparent")
        status_right.grid(row=0, column=2, sticky="e")

        self.session_status_lbl = ctk.CTkLabel(
            status_right,
            text="Status: Not Signed In",
            text_color="#94a3b8",
            font=ctk.CTkFont(size=13, weight="bold"),
        )
        self.session_status_lbl.pack(side="left", padx=(0, 10))

        self.signout_btn = ctk.CTkButton(
            status_right,
            text="Sign Out",
            fg_color="#475569",
            hover_color="#334155",
            width=76,
            height=28,
            command=self._on_click_sign_out,
        )
        self.signout_btn.pack(side="left")

        # ------------------------------------------------------------------
        # Mode A: Interactive Microsoft Single Sign-On Frame (Shown by Default)
        # ------------------------------------------------------------------
        self.sso_mode_frame = ctk.CTkFrame(auth_frame, fg_color="transparent")
        self.sso_mode_frame.grid(
            row=1, column=0, columnspan=2, padx=14, pady=(2, 10), sticky="ew"
        )
        self.sso_mode_frame.grid_columnconfigure(3, weight=1)

        ctk.CTkLabel(self.sso_mode_frame, text="Permission Scope:").grid(
            row=0, column=0, padx=(0, 6), pady=4, sticky="w"
        )
        self.scope_profile_menu = ctk.CTkOptionMenu(
            self.sso_mode_frame,
            values=[
                "full_discovery",
                "core_least_privilege",
                "permission_lifecycle",
                "minimal_bootstrap",
            ],
            width=175,
        )
        self.scope_profile_menu.set("full_discovery")
        self.scope_profile_menu.grid(row=0, column=1, padx=4, pady=4, sticky="w")

        self.consent_var = ctk.BooleanVar(value=False)
        self.consent_chk = ctk.CTkCheckBox(
            self.sso_mode_frame,
            text="Prompt Admin Consent",
            variable=self.consent_var,
        )
        self.consent_chk.grid(row=0, column=2, padx=14, pady=4, sticky="w")

        sso_btn_box = ctk.CTkFrame(self.sso_mode_frame, fg_color="transparent")
        sso_btn_box.grid(row=0, column=3, pady=4, sticky="e")

        self.device_code_btn = ctk.CTkButton(
            sso_btn_box,
            text="🔗 Generate Remote Customer Sign-In Link & Code",
            fg_color="#2563eb",
            hover_color="#1d4ed8",
            font=ctk.CTkFont(size=13, weight="bold"),
            height=34,
            width=330,
            command=self._on_click_device_code_sso,
        )
        self.device_code_btn.pack(side="left", padx=4)

        self.sso_btn = ctk.CTkButton(
            sso_btn_box,
            text="🖥 Local Browser SSO (This Mac)",
            fg_color="#334155",
            hover_color="#1e293b",
            height=34,
            width=225,
            command=self._on_click_browser_sso,
        )
        self.sso_btn.pack(side="left", padx=(4, 0))

        # Inline banner shown when a Remote Customer Sign-In Code is active
        self.remote_customer_banner = ctk.CTkFrame(
            self.sso_mode_frame, corner_radius=8, fg_color="#0f2942"
        )
        self.remote_customer_banner.grid_columnconfigure(0, weight=1)
        self.remote_banner_lbl = ctk.CTkLabel(
            self.remote_customer_banner,
            text="",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#38bdf8",
            anchor="w",
        )
        self.remote_banner_lbl.grid(row=0, column=0, padx=12, pady=8, sticky="ew")
        self.copy_customer_msg_btn = ctk.CTkButton(
            self.remote_customer_banner,
            text="📋 Copy Message for Customer",
            fg_color="#0284c7",
            hover_color="#0369a1",
            height=28,
            width=210,
            command=self._copy_customer_signin_message,
        )
        self.copy_customer_msg_btn.grid(row=0, column=1, padx=10, pady=8, sticky="e")
        self._last_customer_signin_message: str = ""

        # ------------------------------------------------------------------
        # Mode B: App-Only Service Principal Frame (Hidden Until Switched)
        # ------------------------------------------------------------------
        self.app_secret_mode_frame = ctk.CTkFrame(auth_frame, fg_color="transparent")
        self.app_secret_mode_frame.grid_columnconfigure(6, weight=1)

        ctk.CTkLabel(self.app_secret_mode_frame, text="Tenant ID / Domain:").grid(
            row=0, column=0, padx=(0, 6), pady=4, sticky="w"
        )
        self.tenant_entry = ctk.CTkEntry(
            self.app_secret_mode_frame,
            width=195,
            placeholder_text="e.g. o365.globalit.com.tr",
        )
        self.tenant_entry.grid(row=0, column=1, padx=4, pady=4, sticky="w")

        ctk.CTkLabel(self.app_secret_mode_frame, text="Application (Client) ID:").grid(
            row=0, column=2, padx=(12, 6), pady=4, sticky="w"
        )
        self.client_id_entry = ctk.CTkEntry(
            self.app_secret_mode_frame,
            width=255,
            placeholder_text="Paste new App Registration Client ID",
        )
        self.client_id_entry.grid(row=0, column=3, padx=4, pady=4, sticky="w")

        ctk.CTkLabel(self.app_secret_mode_frame, text="Client Secret:").grid(
            row=0, column=4, padx=(12, 6), pady=4, sticky="w"
        )
        self.client_secret_entry = ctk.CTkEntry(
            self.app_secret_mode_frame,
            width=195,
            placeholder_text="Paste Client Secret Value",
            show="*",
        )
        self.client_secret_entry.grid(row=0, column=5, padx=4, pady=4, sticky="w")

        app_btn_box = ctk.CTkFrame(self.app_secret_mode_frame, fg_color="transparent")
        app_btn_box.grid(row=0, column=6, padx=(8, 0), pady=4, sticky="e")

        self.show_app_perms_btn = ctk.CTkButton(
            app_btn_box,
            text="📋 Copy 18 Required Permissions",
            fg_color="#0f766e",
            hover_color="#115e59",
            font=ctk.CTkFont(size=12, weight="bold"),
            height=34,
            width=225,
            command=self._on_click_show_and_copy_app_permissions,
        )
        self.show_app_perms_btn.pack(side="left", padx=(0, 6))

        self.app_only_btn = ctk.CTkButton(
            app_btn_box,
            text="Connect with App Secret",
            fg_color="#2563eb",
            hover_color="#1d4ed8",
            font=ctk.CTkFont(size=13, weight="bold"),
            height=34,
            width=190,
            command=self._on_click_app_only,
        )
        self.app_only_btn.pack(side="left")

        # Inline Required Microsoft Graph Application Permissions Banner (Always shown in App-Only mode)
        self.app_perms_banner = ctk.CTkFrame(
            self.app_secret_mode_frame, corner_radius=8, fg_color="#0f2942"
        )
        self.app_perms_banner.grid(
            row=1, column=0, columnspan=7, padx=0, pady=(6, 2), sticky="ew"
        )
        self.app_perms_banner.grid_columnconfigure(0, weight=1)
        perms_list_str = ", ".join(
            EntraPermissionLifecycleManager.get_app_only_permission_names()
        )
        ctk.CTkLabel(
            self.app_perms_banner,
            text=(
                "Required Microsoft Graph 'Application' Permissions (Grant Admin Consent in Entra -> App registrations -> API permissions):\n"
                f"{perms_list_str}"
            ),
            font=ctk.CTkFont(size=12),
            text_color="#38bdf8",
            anchor="w",
            justify="left",
            wraplength=1320,
        ).grid(row=0, column=0, padx=12, pady=6, sticky="ew")

        # 2. Discovery Control & Progress Bar
        action_frame = ctk.CTkFrame(self, corner_radius=10)
        action_frame.grid(row=1, column=0, padx=16, pady=6, sticky="ew")
        action_frame.grid_columnconfigure(1, weight=1)

        self.run_discovery_btn = ctk.CTkButton(
            action_frame,
            text="▶ Run Automated Tenant Discovery & Build Migration Plan",
            fg_color="#059669",
            hover_color="#047857",
            font=ctk.CTkFont(size=14, weight="bold"),
            height=38,
            width=390,
            command=self._on_click_run_discovery,
        )
        self.run_discovery_btn.grid(row=0, column=0, padx=14, pady=10, sticky="w")

        prog_box = ctk.CTkFrame(action_frame, fg_color="transparent")
        prog_box.grid(row=0, column=1, padx=10, pady=10, sticky="ew")
        prog_box.grid_columnconfigure(0, weight=1)

        self.progress_bar = ctk.CTkProgressBar(prog_box, height=12)
        self.progress_bar.grid(row=0, column=0, sticky="ew", pady=(2, 4))
        self.progress_bar.set(0.0)

        self.progress_lbl = ctk.CTkLabel(
            prog_box,
            text="Ready. Sign in with Microsoft SSO above, then click 'Run Automated Tenant Discovery'.",
            font=ctk.CTkFont(size=12),
            text_color="#cbd5e1",
        )
        self.progress_lbl.grid(row=1, column=0, sticky="w")

        export_box = ctk.CTkFrame(action_frame, fg_color="transparent")
        export_box.grid(row=0, column=2, padx=14, pady=10, sticky="e")

        self.export_btn = ctk.CTkButton(
            export_box,
            text="⬇ Export All (CSV + Excel + HTML)",
            fg_color="#4f46e5",
            hover_color="#4338ca",
            font=ctk.CTkFont(size=13, weight="bold"),
            height=38,
            width=215,
            command=self._on_click_export_all,
        )
        self.export_btn.pack(side="left", padx=4)

        self.report_back_btn = ctk.CTkButton(
            export_box,
            text="📤 Report Back (Drive + BigQuery)",
            fg_color="#0284c7",
            hover_color="#0369a1",
            font=ctk.CTkFont(size=13, weight="bold"),
            height=38,
            width=235,
            command=self._on_click_report_back,
        )
        self.report_back_btn.pack(side="left", padx=4)

        self.revoke_top_btn = ctk.CTkButton(
            export_box,
            text="🛡 Revoke Permissions & Proof",
            fg_color="#dc2626",
            hover_color="#b91c1c",
            font=ctk.CTkFont(size=13, weight="bold"),
            height=38,
            width=215,
            command=self._on_click_revoke_and_export_proof,
        )
        self.revoke_top_btn.pack(side="left", padx=4)

        # 3. Main Tabview
        self.tabs = ctk.CTkTabview(self, corner_radius=10)
        self.tabs.grid(row=2, column=0, padx=16, pady=(6, 14), sticky="nsew")

        self.tab_checklist = self.tabs.add("1. Customer Deployment Checklist (Auto-Populated)")
        self.tab_waves = self.tabs.add("2. Google Migration Planner — Wave Schedule & ETAs")
        self.tab_risks = self.tabs.add("3. Architecture & Risk Advisor")
        self.tab_telemetry = self.tabs.add("4. Raw Tenant Telemetry & DNS / Scopes")
        self.tab_offboarding = self.tabs.add("5. Entra Enterprise App & Offboarding Proof")

        self._build_checklist_tab()
        self._build_waves_tab()
        self._build_risks_tab()
        self._build_telemetry_tab()
        self._build_offboarding_tab()

    def _build_checklist_tab(self) -> None:
        self.tab_checklist.grid_columnconfigure(0, weight=3)
        self.tab_checklist.grid_columnconfigure(1, weight=2)
        self.tab_checklist.grid_rowconfigure(1, weight=1)

        # Filter bar
        filter_bar = ctk.CTkFrame(self.tab_checklist, fg_color="transparent")
        filter_bar.grid(row=0, column=0, columnspan=2, padx=8, pady=6, sticky="ew")

        ctk.CTkLabel(filter_bar, text="Filter by Section:").pack(side="left", padx=(4, 6))
        self.section_filter_menu = ctk.CTkOptionMenu(
            filter_bar,
            values=["All Sections"],
            width=260,
            command=lambda _: self._refresh_checklist_view(),
        )
        self.section_filter_menu.pack(side="left", padx=4)

        ctk.CTkLabel(filter_bar, text="Search:").pack(side="left", padx=(14, 6))
        self.search_entry = ctk.CTkEntry(
            filter_bar, width=240, placeholder_text="Search question or answer..."
        )
        self.search_entry.pack(side="left", padx=4)
        self.search_entry.bind("<KeyRelease>", lambda _: self._refresh_checklist_view())

        self.checklist_count_lbl = ctk.CTkLabel(
            filter_bar, text="0 checklist items loaded", text_color="#94a3b8"
        )
        self.checklist_count_lbl.pack(side="right", padx=10)

        # Scrollable list of checklist items on the left
        self.checklist_scroll = ctk.CTkScrollableFrame(self.tab_checklist, corner_radius=8)
        self.checklist_scroll.grid(row=1, column=0, padx=(8, 4), pady=6, sticky="nsew")
        self.checklist_scroll.grid_columnconfigure(0, weight=1)

        # Inspector / Inline Editor on the right
        editor_frame = ctk.CTkFrame(self.tab_checklist, corner_radius=8)
        editor_frame.grid(row=1, column=1, padx=(4, 8), pady=6, sticky="nsew")
        editor_frame.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            editor_frame,
            text="Checklist Item Inspector & Override Editor",
            font=ctk.CTkFont(size=15, weight="bold"),
        ).grid(row=0, column=0, padx=14, pady=(12, 6), sticky="w")

        self.ed_section_lbl = ctk.CTkLabel(
            editor_frame, text="Section: —", text_color="#60a5fa", anchor="w"
        )
        self.ed_section_lbl.grid(row=1, column=0, padx=14, pady=2, sticky="ew")

        self.ed_question_lbl = ctk.CTkLabel(
            editor_frame,
            text="Click any checklist row on the left to inspect or edit its answer.",
            wraplength=420,
            justify="left",
            font=ctk.CTkFont(size=13, weight="bold"),
        )
        self.ed_question_lbl.grid(row=2, column=0, padx=14, pady=6, sticky="w")

        ctk.CTkLabel(editor_frame, text="Yes/No or Primary Column:").grid(
            row=3, column=0, padx=14, pady=(8, 2), sticky="w"
        )
        self.ed_col2_entry = ctk.CTkEntry(editor_frame)
        self.ed_col2_entry.grid(row=4, column=0, padx=14, pady=2, sticky="ew")

        ctk.CTkLabel(editor_frame, text="Detailed Answer (Auto-Discovered / Editable):").grid(
            row=5, column=0, padx=14, pady=(8, 2), sticky="w"
        )
        self.ed_col3_text = ctk.CTkTextbox(editor_frame, height=110)
        self.ed_col3_text.grid(row=6, column=0, padx=14, pady=2, sticky="ew")

        ctk.CTkLabel(editor_frame, text="Discovery Source & Graph/DNS Endpoint:").grid(
            row=7, column=0, padx=14, pady=(8, 2), sticky="w"
        )
        self.ed_source_lbl = ctk.CTkLabel(
            editor_frame, text="—", text_color="#34d399", anchor="w", wraplength=420
        )
        self.ed_source_lbl.grid(row=8, column=0, padx=14, pady=2, sticky="w")

        ctk.CTkLabel(editor_frame, text="Google Workspace Architecture Recommendation:").grid(
            row=9, column=0, padx=14, pady=(8, 2), sticky="w"
        )
        self.ed_rec_text = ctk.CTkTextbox(editor_frame, height=95)
        self.ed_rec_text.grid(row=10, column=0, padx=14, pady=2, sticky="ew")

        self.save_row_btn = ctk.CTkButton(
            editor_frame,
            text="Save Override to Checklist Row",
            fg_color="#2563eb",
            command=self._save_selected_checklist_row,
        )
        self.save_row_btn.grid(row=11, column=0, padx=14, pady=12, sticky="ew")

    def _build_waves_tab(self) -> None:
        self.tab_waves.grid_columnconfigure(0, weight=1)
        self.tab_waves.grid_rowconfigure(2, weight=1)

        # KPI Header
        self.kpi_frame = ctk.CTkFrame(self.tab_waves, corner_radius=8)
        self.kpi_frame.grid(row=0, column=0, padx=8, pady=6, sticky="ew")
        for i in range(5):
            self.kpi_frame.grid_columnconfigure(i, weight=1)

        self.kpi_labels: List[ctk.CTkLabel] = []
        kpi_titles = [
            "Paid Licenses & File QPS",
            "Exchange Online ETA",
            "OneDrive ETA",
            "SharePoint Sites ETA",
            "Microsoft Teams ETA",
        ]
        for idx, t in enumerate(kpi_titles):
            card = ctk.CTkFrame(self.kpi_frame, corner_radius=6, fg_color="#1e293b")
            card.grid(row=0, column=idx, padx=6, pady=8, sticky="ew")
            ctk.CTkLabel(
                card, text=t, font=ctk.CTkFont(size=12, weight="bold"), text_color="#94a3b8"
            ).pack(padx=10, pady=(8, 2), anchor="w")
            val_lbl = ctk.CTkLabel(
                card, text="—", font=ctk.CTkFont(size=14, weight="bold")
            )
            val_lbl.pack(padx=10, pady=(2, 8), anchor="w")
            self.kpi_labels.append(val_lbl)

        # Wave Controls
        ctrl_bar = ctk.CTkFrame(self.tab_waves, fg_color="transparent")
        ctrl_bar.grid(row=1, column=0, padx=8, pady=4, sticky="ew")

        ctk.CTkLabel(ctrl_bar, text="Max Mailboxes per Wave:").pack(side="left", padx=(6, 4))
        self.wave_size_menu = ctk.CTkOptionMenu(
            ctrl_bar, values=["50", "100", "250", "500", "1000", "2000"], width=100
        )
        self.wave_size_menu.set("500")
        self.wave_size_menu.pack(side="left", padx=4)

        ctk.CTkLabel(ctrl_bar, text="Teams Parallel Migration Lanes:").pack(
            side="left", padx=(16, 4)
        )
        self.teams_lanes_menu = ctk.CTkOptionMenu(
            ctrl_bar, values=["5", "10", "20", "35", "50"], width=90
        )
        self.teams_lanes_menu.set("10")
        self.teams_lanes_menu.pack(side="left", padx=4)

        ctk.CTkButton(
            ctrl_bar,
            text="Recalculate Google Water-Filling Waves",
            width=240,
            command=self._recalculate_waves,
        ).pack(side="left", padx=14)

        self.waves_text = ctk.CTkTextbox(
            self.tab_waves, font=ctk.CTkFont(family="Menlo", size=13)
        )
        self.waves_text.grid(row=2, column=0, padx=8, pady=6, sticky="nsew")

    def _build_risks_tab(self) -> None:
        self.tab_risks.grid_columnconfigure(0, weight=1)
        self.tab_risks.grid_rowconfigure(0, weight=1)
        self.risks_text = ctk.CTkTextbox(
            self.tab_risks, font=ctk.CTkFont(family="Menlo", size=13)
        )
        self.risks_text.grid(row=0, column=0, padx=8, pady=8, sticky="nsew")

    def _build_telemetry_tab(self) -> None:
        self.tab_telemetry.grid_columnconfigure(0, weight=1)
        self.tab_telemetry.grid_rowconfigure(0, weight=1)
        self.telemetry_text = ctk.CTkTextbox(
            self.tab_telemetry, font=ctk.CTkFont(family="Menlo", size=13)
        )
        self.telemetry_text.grid(row=0, column=0, padx=8, pady=8, sticky="nsew")

    def _build_offboarding_tab(self) -> None:
        self.tab_offboarding.grid_columnconfigure(0, weight=1)
        self.tab_offboarding.grid_rowconfigure(1, weight=1)

        ctrl = ctk.CTkFrame(self.tab_offboarding, fg_color="transparent")
        ctrl.grid(row=0, column=0, padx=8, pady=6, sticky="ew")

        ctk.CTkButton(
            ctrl,
            text="📋 App-Only Required Permissions (18)",
            fg_color="#0284c7",
            hover_color="#0369a1",
            width=245,
            command=self._on_click_show_and_copy_app_permissions,
        ).pack(side="left", padx=4)

        ctk.CTkButton(
            ctrl,
            text="🔍 Inspect Enterprise App & Grants",
            fg_color="#2563eb",
            width=225,
            command=self._on_click_inspect_enterprise_app,
        ).pack(side="left", padx=4)

        ctk.CTkButton(
            ctrl,
            text="↗ Open in Entra Portal",
            fg_color="#334155",
            width=170,
            command=self._on_click_open_entra_portal,
        ).pack(side="left", padx=4)

        ctk.CTkButton(
            ctrl,
            text="🏷 Register Dedicated Entra App",
            fg_color="#0f766e",
            hover_color="#115e59",
            width=215,
            command=self._on_click_register_dedicated_app,
        ).pack(side="left", padx=4)

        ctk.CTkButton(
            ctrl,
            text="🛡 Revoke All Tenant Permissions & Export Proof",
            fg_color="#dc2626",
            hover_color="#b91c1c",
            font=ctk.CTkFont(size=13, weight="bold"),
            width=320,
            command=self._on_click_revoke_and_export_proof,
        ).pack(side="right", padx=4)

        self.offboarding_text = ctk.CTkTextbox(
            self.tab_offboarding, font=ctk.CTkFont(family="Menlo", size=13)
        )
        self.offboarding_text.grid(row=1, column=0, padx=8, pady=6, sticky="nsew")
        self.offboarding_text.insert(
            "1.0",
            "=== MICROSOFT ENTRA ID ENTERPRISE APPLICATION & CLIENT OFFBOARDING LIFECYCLE ===\n\n"
            "Why didn't the app show up under 'Enterprise applications' by default?\n"
            "1. Zero-setup SSO uses Microsoft's pre-registered Public Client ID (14d82eec-204b-4c2f-b7e8-296a70dab67e),\n"
            "   which appears in Entra ID as 'Microsoft Graph Command Line Tools'.\n"
            "2. In the Microsoft Entra Admin Center -> Enterprise applications blade, Microsoft's default filter\n"
            "   (Application type == Enterprise Applications) hides service principals that do not carry the\n"
            "   'WindowsAzureActiveDirectoryIntegratedApp' tag unless you switch the filter to 'All applications'.\n\n"
            "What you can do here:\n"
            "• Click [🔍 Inspect Enterprise App & Grants] to query the exact Service Principal Object ID,\n"
            "  all active OAuth2 delegated scopes, and get the PowerShell verification script.\n"
            "• Click [↗ Open in Entra Portal] to jump straight to the exact Entra Permissions blade.\n"
            "• Click [🏷 Register Dedicated Entra App] to create a dedicated 'Enterprise Migration Planner'\n"
            "  Enterprise Application in the tenant under your own assessment name.\n"
            "• Click [🛡 Revoke All Tenant Permissions & Export Proof] when finished to delete all\n"
            "  OAuth2 permission grants via Graph API, clear your local token cache, verify 0 permissions remain,\n"
            "  and generate a printable HTML/PDF & JSON Security Offboarding Certificate for your client CISO.\n",
        )

    # ------------------------------------------------------------------
    # Authentication Actions
    # ------------------------------------------------------------------
    def _on_switch_auth_mode(self, selected_mode: str) -> None:
        """Toggle between Interactive Microsoft SSO and App-Only (Client ID & Secret) without cluttering the header."""
        if "App-Only" in selected_mode:
            self.sso_mode_frame.grid_remove()
            self.app_secret_mode_frame.grid(
                row=1, column=0, columnspan=2, padx=14, pady=(2, 10), sticky="ew"
            )
            # Clear any stale revocation receipt from a previous run and show the App-Only Required Permissions Guide
            guide = EntraPermissionLifecycleManager.build_app_only_permissions_guide()
            self._set_offboarding_text(guide)
            self.tabs.set("5. Entra Enterprise App & Offboarding Proof")
            self.progress_lbl.configure(
                text="App-Only Mode selected: Grant the 18 Read-Only Microsoft Graph 'Application' permissions listed below to your new App Registration."
            )
        else:
            self.app_secret_mode_frame.grid_remove()
            self.sso_mode_frame.grid(
                row=1, column=0, columnspan=2, padx=14, pady=(2, 10), sticky="ew"
            )

    def _on_click_show_and_copy_app_permissions(self) -> None:
        """Display the complete App-Only permissions table and copy all 18 permission names + setup guide to clipboard."""
        guide = EntraPermissionLifecycleManager.build_app_only_permissions_guide()
        perms_csv = ", ".join(
            EntraPermissionLifecycleManager.get_app_only_permission_names()
        )
        self.clipboard_clear()
        self.clipboard_append(perms_csv)
        self._set_offboarding_text(guide)
        self.tabs.set("5. Entra Enterprise App & Offboarding Proof")
        self.show_app_perms_btn.configure(text="✓ 18 Permissions Copied!")
        self.progress_lbl.configure(
            text="Copied all 18 Microsoft Graph Application permission names to clipboard! Full setup guide & PowerShell script shown below."
        )
        self.after(
            2800,
            lambda: self.show_app_perms_btn.configure(
                text="📋 Copy 18 Required Permissions"
            ),
        )

    def _copy_customer_signin_message(self) -> None:
        if not self._last_customer_signin_message:
            return
        self.clipboard_clear()
        self.clipboard_append(self._last_customer_signin_message)
        self.copy_customer_msg_btn.configure(text="✓ Copied to Clipboard!")
        self.after(
            2500,
            lambda: self.copy_customer_msg_btn.configure(
                text="📋 Copy Message for Customer"
            ),
        )

    def _try_auto_restore_session(self) -> None:
        def _worker() -> None:
            info = self.auth_manager.try_restore_cached_session()
            if info:
                self.after(0, lambda: self._update_auth_badge(info))

        threading.Thread(target=_worker, daemon=True).start()

    def _update_auth_badge(self, info: AuthSessionInfo) -> None:
        self.remote_customer_banner.grid_remove()
        self.tenant_entry.delete(0, "end")
        self.tenant_entry.insert(0, info.tenant_id)
        self.session_status_lbl.configure(
            text=f"✓ Connected: {info.user_display_name} ({info.user_principal_name}) | Tenant: {info.tenant_id[:18]} | Scopes: {len(info.all_permissions)}",
            text_color="#10b981",
        )
        self.progress_lbl.configure(
            text=f"Authenticated as {info.user_principal_name}. Click '▶ Run Automated Tenant Discovery' to scan the tenant."
        )

    def _on_click_browser_sso(self) -> None:
        client_id = self.client_id_entry.get().strip() or DEFAULT_PUBLIC_CLIENT_ID
        profile_key = self.scope_profile_menu.get()
        scopes = SCOPE_PROFILES.get(profile_key, SCOPE_PROFILES["full_discovery"])
        prompt_consent = bool(self.consent_var.get())

        self.auth_manager.tenant_id = "organizations"
        self.auth_manager.client_id = client_id
        self.sso_btn.configure(state="disabled", text="Waiting for Browser...")

        def _worker() -> None:
            try:
                info = self.auth_manager.sign_in_interactive_sso(
                    scopes=scopes,
                    login_hint=None,
                    prompt_admin_consent=prompt_consent,
                    status_callback=lambda msg: self.after(
                        0, lambda m=msg: self.progress_lbl.configure(text=m)
                    ),
                )
                self.after(0, lambda: self._update_auth_badge(info))
            except Exception as exc:
                self.after(
                    0,
                    lambda e=exc: messagebox.showerror(
                        "Single Sign-On Error", str(e)
                    ),
                )
            finally:
                self.after(
                    0,
                    lambda: self.sso_btn.configure(
                        state="normal", text="🖥 Local Browser SSO (This Mac)"
                    ),
                )

        threading.Thread(target=_worker, daemon=True).start()

    def _on_click_device_code_sso(self) -> None:
        client_id = self.client_id_entry.get().strip() or DEFAULT_PUBLIC_CLIENT_ID
        profile_key = self.scope_profile_menu.get()
        scopes = SCOPE_PROFILES.get(profile_key, SCOPE_PROFILES["full_discovery"])

        self.auth_manager.tenant_id = "organizations"
        self.auth_manager.client_id = client_id

        def _worker() -> None:
            try:
                flow = self.auth_manager.start_device_code_flow(scopes=scopes)
                user_code = flow.get("user_code", "")
                verify_url = flow.get("verification_uri", "https://microsoft.com/devicelogin")

                def _show_customer_banner() -> None:
                    self._last_customer_signin_message = (
                        f"Please sign in to authorize the read-only Microsoft 365 Discovery Assessment:\n"
                        f"1. Open link: {verify_url}\n"
                        f"2. Enter code: {user_code}"
                    )
                    self.clipboard_clear()
                    self.clipboard_append(self._last_customer_signin_message)
                    self.remote_banner_lbl.configure(
                        text=f"Send to Customer  ➜   Link: {verify_url}   |   One-Time Code: {user_code}   (Copied to clipboard — waiting for customer sign-in...)"
                    )
                    self.remote_customer_banner.grid(
                        row=1, column=0, columnspan=4, padx=0, pady=(8, 2), sticky="ew"
                    )
                    self.progress_lbl.configure(
                        text=f"Customer Sign-In Link & Code ({user_code}) copied to clipboard! Paste it to your customer in Meet/Teams/Email."
                    )

                self.after(0, _show_customer_banner)
                info = self.auth_manager.poll_device_code_flow(flow)
                self.after(0, lambda: self._update_auth_badge(info))
            except Exception as exc:
                self.after(
                    0,
                    lambda e=exc: messagebox.showerror("Remote Customer SSO Error", str(e)),
                )

        threading.Thread(target=_worker, daemon=True).start()

    def _on_click_app_only(self) -> None:
        tenant = self.tenant_entry.get().strip()
        client_id = self.client_id_entry.get().strip()
        secret = self.client_secret_entry.get().strip()
        if not tenant or tenant.lower() in ("organizations", "common"):
            messagebox.showwarning(
                "Tenant ID or Domain Required",
                "App-Only authentication requires your specific Tenant ID or primary domain (e.g. 'o365.globalit.com.tr').",
            )
            return
        if not client_id:
            messagebox.showwarning(
                "Application (Client) ID Required",
                "Paste the Application (Client) ID of the App Registration you created in Microsoft Entra ID.",
            )
            return
        if not secret:
            messagebox.showwarning(
                "Client Secret Required",
                "Paste the Client Secret Value from Entra ID -> App registrations -> Certificates & secrets.",
            )
            return

        self.auth_manager.tenant_id = tenant
        self.auth_manager.client_id = client_id
        self.auth_manager.client_secret = secret

        def _worker() -> None:
            try:
                info = self.auth_manager.sign_in_app_only()
                self.after(0, lambda: self._update_auth_badge(info))
            except Exception as exc:
                self.after(
                    0, lambda e=exc: messagebox.showerror("App-Only Auth Error", str(e))
                )

        threading.Thread(target=_worker, daemon=True).start()

    def _on_click_sign_out(self) -> None:
        self.auth_manager.clear_cached_session()
        self.session_status_lbl.configure(
            text="Status: Signed Out", text_color="#94a3b8"
        )
        self.progress_lbl.configure(text="Signed out and cleared local session cache.")

    # ------------------------------------------------------------------
    # Discovery & Planning Execution
    # ------------------------------------------------------------------
    def _on_click_run_discovery(self) -> None:
        if not self.auth_manager.session_info:
            messagebox.showwarning(
                "Sign In Required",
                "Please click 'Sign in with Microsoft (Browser SSO)' or 'Device Code SSO' first to authenticate to your test tenant.",
            )
            return

        self.run_discovery_btn.configure(state="disabled", text="Scanning Tenant...")
        self.progress_bar.set(0.02)

        def _worker() -> None:
            try:
                graph = GraphClient(self.auth_manager)
                orchestrator = DiscoveryOrchestrator(graph)
                bundle = orchestrator.run_full_discovery(
                    progress_callback=lambda pct, msg: self.after(
                        0, lambda p=pct, m=msg: self._update_progress(p, m)
                    )
                )
                mapper = ChecklistMapper()
                rows = mapper.build_checklist(bundle)

                eta_engine = MigrationETAEngine()
                wave_max = int(self.wave_size_menu.get())
                lanes = int(self.teams_lanes_menu.get())
                plan = eta_engine.build_migration_plan(
                    bundle, max_users_per_wave=wave_max, teams_parallel_lanes=lanes
                )

                advisor = RiskAdvisor()
                findings = advisor.analyze(bundle)

                self.bundle = bundle
                self.checklist_rows = rows
                self.migration_plan = plan
                self.findings = findings

                self.after(0, self._populate_all_views)
            except Exception as exc:
                self.after(
                    0,
                    lambda e=exc: messagebox.showerror(
                        "Discovery Error", f"Failed during tenant discovery:\n{e}"
                    ),
                )
            finally:
                self.after(
                    0,
                    lambda: self.run_discovery_btn.configure(
                        state="normal",
                        text="▶ Run Automated Tenant Discovery & Build Migration Plan",
                    ),
                )

        threading.Thread(target=_worker, daemon=True).start()

    def _update_progress(self, pct: float, msg: str) -> None:
        self.progress_bar.set(pct)
        self.progress_lbl.configure(text=msg)

    def _populate_all_views(self) -> None:
        if not self.bundle:
            return

        # Update section filter dropdown
        sections = ["All Sections"]
        for r in self.checklist_rows:
            if r.section not in sections:
                sections.append(r.section)
        self.section_filter_menu.configure(values=sections)
        self.section_filter_menu.set("All Sections")

        self._refresh_checklist_view()
        self._refresh_waves_view()
        self._refresh_risks_view()
        self._refresh_telemetry_view()

    def _refresh_checklist_view(self) -> None:
        for child in self.checklist_scroll.winfo_children():
            child.destroy()

        sec_filter = self.section_filter_menu.get()
        query = self.search_entry.get().strip().lower()

        filtered: List[tuple[int, ChecklistRow]] = []
        for idx, r in enumerate(self.checklist_rows):
            if sec_filter != "All Sections" and r.section != sec_filter:
                continue
            if query and not (
                query in r.question.lower()
                or query in r.col2.lower()
                or query in r.col3.lower()
                or query in r.section.lower()
            ):
                continue
            filtered.append((idx, r))

        self.checklist_count_lbl.configure(
            text=f"Showing {len(filtered)} of {len(self.checklist_rows)} checklist items"
        )

        current_sec = None
        row_grid = 0
        for orig_idx, r in filtered:
            if r.section != current_sec:
                sec_hdr = ctk.CTkLabel(
                    self.checklist_scroll,
                    text=f"■ {r.section}",
                    font=ctk.CTkFont(size=14, weight="bold"),
                    text_color="#60a5fa",
                    anchor="w",
                )
                sec_hdr.grid(
                    row=row_grid, column=0, padx=6, pady=(10, 4), sticky="ew"
                )
                row_grid += 1
                current_sec = r.section

            item_card = ctk.CTkFrame(
                self.checklist_scroll, corner_radius=6, fg_color="#1e293b"
            )
            item_card.grid(row=row_grid, column=0, padx=6, pady=3, sticky="ew")
            item_card.grid_columnconfigure(0, weight=1)

            ans_preview = r.col3 if r.col3 else r.col2
            badge = "AUTO" if "Auto" in r.source else "MANUAL"
            badge_color = "#10b981" if badge == "AUTO" else "#f59e0b"

            q_lbl = ctk.CTkLabel(
                item_card,
                text=f"[{badge}] {r.question}",
                font=ctk.CTkFont(size=12, weight="bold"),
                text_color=badge_color if badge == "MANUAL" else "#f8fafc",
                anchor="w",
                justify="left",
                wraplength=680,
            )
            q_lbl.grid(row=0, column=0, padx=10, pady=(6, 2), sticky="w")

            a_lbl = ctk.CTkLabel(
                item_card,
                text=f"Answer: {ans_preview[:180]}",
                font=ctk.CTkFont(size=12),
                text_color="#cbd5e1",
                anchor="w",
                justify="left",
                wraplength=680,
            )
            a_lbl.grid(row=1, column=0, padx=10, pady=(0, 6), sticky="w")

            edit_btn = ctk.CTkButton(
                item_card,
                text="Inspect / Edit",
                width=95,
                height=26,
                fg_color="#334155",
                command=lambda i=orig_idx: self._select_checklist_row(i),
            )
            edit_btn.grid(row=0, column=1, rowspan=2, padx=8, pady=6)
            row_grid += 1

    def _select_checklist_row(self, idx: int) -> None:
        if idx < 0 or idx >= len(self.checklist_rows):
            return
        self._selected_row_idx = idx
        r = self.checklist_rows[idx]
        self.ed_section_lbl.configure(text=f"Section: {r.section}")
        self.ed_question_lbl.configure(text=r.question)
        self.ed_col2_entry.delete(0, "end")
        self.ed_col2_entry.insert(0, r.col2)
        self.ed_col3_text.delete("1.0", "end")
        self.ed_col3_text.insert("1.0", r.col3)
        self.ed_source_lbl.configure(text=f"{r.source} — {r.endpoint}")
        self.ed_rec_text.delete("1.0", "end")
        self.ed_rec_text.insert("1.0", r.gws_recommendation)

    def _save_selected_checklist_row(self) -> None:
        if self._selected_row_idx is None:
            return
        r = self.checklist_rows[self._selected_row_idx]
        r.col2 = self.ed_col2_entry.get().strip()
        r.col3 = self.ed_col3_text.get("1.0", "end").strip()
        r.gws_recommendation = self.ed_rec_text.get("1.0", "end").strip()
        r.source = "Consultant Edited / Verified"
        self._refresh_checklist_view()

    def _recalculate_waves(self) -> None:
        if not self.bundle:
            return
        eta_engine = MigrationETAEngine()
        self.migration_plan = eta_engine.build_migration_plan(
            self.bundle,
            max_users_per_wave=int(self.wave_size_menu.get()),
            teams_parallel_lanes=int(self.teams_lanes_menu.get()),
        )
        self._refresh_waves_view()

    def _refresh_waves_view(self) -> None:
        if not self.bundle or not self.migration_plan:
            return
        p = self.migration_plan
        ex = self.bundle.exchange
        ft = self.bundle.files_teams

        self.kpi_labels[0].configure(
            text=f"{p.total_licenses:,} seats | OD {p.onedrive_qps_limit}/s | SP {p.sharepoint_qps_limit}/s"
        )
        self.kpi_labels[1].configure(
            text=f"{ex.total_mailboxes:,} mbx | Full: {format_duration_dhms(p.exchange_full_seconds)} | Delta: {format_duration_dhms(p.exchange_delta_seconds)}"
        )
        self.kpi_labels[2].configure(
            text=f"{ft.total_onedrive_accounts:,} drives | Full: {format_duration_dhms(p.onedrive_full_seconds)}"
        )
        self.kpi_labels[3].configure(
            text=f"{ft.total_sharepoint_sites:,} sites | Full: {format_duration_dhms(p.sharepoint_full_seconds)}"
        )
        self.kpi_labels[4].configure(
            text=f"{ft.total_teams:,} teams | Full: {format_duration_dhms(p.teams_full_seconds)}"
        )

        lines: List[str] = []
        lines.append(
            "====================================================================================================================="
        )
        lines.append(
            f"{'WAVE':<8} {'WAVE NAME':<48} {'COUNT':>8} {'ITEMS/FILES':>14} {'VOLUME':>10} {'FULL ETA':>11} {'PRE-STAGE':>11} {'DELTA (10%)':>11}"
        )
        lines.append(
            "====================================================================================================================="
        )
        for w in p.waves:
            lines.append(
                f"Wave {w.wave_number:<3} {w.wave_name[:46]:<48} {w.resource_count:>8,} {w.total_items:>14,} {w.total_gb:>7.2f} GB {w.full_eta_formatted:>11} {w.prestage_eta_formatted:>11} {w.delta_eta_formatted:>11}"
            )
            if w.members_preview:
                lines.append(
                    f"         Sample Resources: {', '.join(w.members_preview[:5])}"
                )
            lines.append("-" * 117)

        self.waves_text.delete("1.0", "end")
        self.waves_text.insert("1.0", "\n".join(lines))

    def _refresh_risks_view(self) -> None:
        lines: List[str] = []
        for idx, f_item in enumerate(self.findings, 1):
            lines.append(f"[{f_item.severity}] {idx}. {f_item.category} — {f_item.title}")
            lines.append(f"   Discovered State : {f_item.discovered_state}")
            lines.append(f"   GWS Action Plan  : {f_item.recommendation}")
            lines.append("")
        self.risks_text.delete("1.0", "end")
        self.risks_text.insert("1.0", "\n".join(lines) or "No risk findings generated.")

    def _refresh_telemetry_view(self) -> None:
        if not self.bundle:
            return
        b = self.bundle
        lines: List[str] = []
        lines.append(f"=== TENANT TELEMETRY & DIAGNOSTICS ({b.collected_at_iso}) ===")
        lines.append(f"Organization : {b.identity.organization_name} ({b.identity.tenant_id})")
        lines.append(f"Default Dom  : {b.identity.default_domain}")
        lines.append(f"API Calls    : {b.api_calls_made} calls in {b.elapsed_seconds}s")
        lines.append("")
        lines.append("=== VERIFIED DOMAINS & LIVE PUBLIC DNS (MX / SPF / DMARC) ===")
        if b.exchange.dns_report:
            for d in b.exchange.dns_report.domains:
                lines.append(f"• {d.domain} (Auth: {d.authentication_type}, Default: {d.is_default})")
                lines.append(f"    MX Records : {', '.join(d.mx_records) or 'None'}")
                lines.append(f"    SPF Record : {d.spf_record or 'None'}")
                lines.append(f"    DMARC      : {d.dmarc_policy} ({d.dmarc_record or 'None'})")
                lines.append(f"    Gateways   : {', '.join(d.detected_gateways) or 'None'}")
        lines.append("")
        lines.append("=== ACTIVE LICENSES (SUBSCRIBED SKUs) ===")
        for s in b.identity.active_skus:
            lines.append(
                f"• {s['friendlyName']} [{s['skuPartNumber']}]: {s['consumedUnits']} assigned / {s['enabledUnits']} enabled"
            )
        lines.append("")
        lines.append(f"=== SAML SSO ENTERPRISE APPS ({len(b.identity.saml_apps)}) ===")
        lines.append(", ".join(b.identity.saml_apps) or "None")
        lines.append("")
        lines.append(f"=== PERMISSION / ENDPOINT WARNINGS ({len(b.permission_warnings)}) ===")
        if b.permission_warnings:
            for w in b.permission_warnings:
                lines.append(f"• HTTP {w['status']} on /{w['endpoint']}: {w['message']}")
        else:
            lines.append("All queried Microsoft Graph endpoints succeeded with 0 permission warnings!")

        self.telemetry_text.delete("1.0", "end")
        self.telemetry_text.insert("1.0", "\n".join(lines))

    # ------------------------------------------------------------------
    # Export All Reports
    # ------------------------------------------------------------------
    def _on_click_export_all(self) -> None:
        if not self.bundle or not self.checklist_rows or not self.migration_plan:
            messagebox.showwarning(
                "No Discovery Data",
                "Run tenant discovery first before exporting reports.",
            )
            return

        out_dir_str = filedialog.askdirectory(
            title="Select Output Folder for Customer Deployment Checklist & Migration Plan"
        )
        if not out_dir_str:
            return

        out_dir = Path(out_dir_str)
        org_slug = (
            (self.bundle.identity.organization_name or self.bundle.identity.default_domain or "tenant")
            .lower()
            .replace(" ", "_")
            .replace(".", "_")
        )

        cust_csv = ReportExporter.export_customer_template_csv(
            self.checklist_rows,
            out_dir / f"Deployment_Checklist_{org_slug}_Customer_Format.csv",
            include_broadened=True,
        )
        cons_csv = ReportExporter.export_consultant_enriched_csv(
            self.checklist_rows,
            out_dir / f"Deployment_Checklist_{org_slug}_Consultant_Matrix.csv",
        )
        xls_path = ReportExporter.export_multi_tab_excel_workbook(
            self.bundle,
            self.checklist_rows,
            self.migration_plan,
            self.findings,
            out_dir / f"Migration_Planner_Workbook_{org_slug}.xls",
        )
        html_path = ReportExporter.export_executive_html_report(
            self.bundle,
            self.checklist_rows,
            self.migration_plan,
            self.findings,
            out_dir / f"Executive_Migration_Report_{org_slug}.html",
        )

        webbrowser.open(f"file://{html_path.resolve()}")
        messagebox.showinfo(
            "Export Complete",
            f"Exported 4 enterprise deliverables to {out_dir}:\n\n"
            f"1. {cust_csv.name} (Exact Customer Template CSV)\n"
            f"2. {cons_csv.name} (Enriched Consultant Matrix CSV)\n"
            f"3. {xls_path.name} (Multi-Tab Excel Workbook)\n"
            f"4. {html_path.name} (Executive HTML Report — opened in browser)",
        )

    def _on_click_report_back(self) -> None:
        """Open the Serverless Google Drive + BigQuery Report Back dialog."""
        dlg = ctk.CTkToplevel(self)
        dlg.title("📤 Report Back Assessment to Google Drive & BigQuery")
        dlg.geometry("780x580")
        dlg.grab_set()
        dlg.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            dlg,
            text="📤 Send Assessment to Google Drive & BigQuery (Serverless Relay)",
            font=ctk.CTkFont(size=16, weight="bold"),
        ).grid(row=0, column=0, columnspan=2, padx=16, pady=(14, 4), sticky="w")

        ctk.CTkLabel(
            dlg,
            text="Uploads all 5 deliverables (Customer CSV, Matrix CSV, .xls, Executive HTML, JSON) to your Google Drive folder and streams 73+ checklist answers & sizing telemetry to BigQuery.",
            text_color="#94a3b8",
            wraplength=740,
            justify="left",
        ).grid(row=1, column=0, columnspan=2, padx=16, pady=(0, 10), sticky="w")

        drive_var = ctk.BooleanVar(value=True)
        bq_var = ctk.BooleanVar(value=True)
        chk_frame = ctk.CTkFrame(dlg, fg_color="transparent")
        chk_frame.grid(row=2, column=0, columnspan=2, padx=16, pady=4, sticky="ew")
        ctk.CTkCheckBox(
            chk_frame,
            text="📁 Upload 5 Deliverables to Google Drive",
            variable=drive_var,
        ).pack(side="left", padx=(0, 20))
        ctk.CTkCheckBox(
            chk_frame,
            text="📊 Stream Structured Telemetry & 73 Checklist Rows to BigQuery",
            variable=bq_var,
        ).pack(side="left")

        ctk.CTkLabel(dlg, text="Relay Webhook URL:").grid(
            row=3, column=0, padx=16, pady=6, sticky="w"
        )
        wh_entry = ctk.CTkEntry(
            dlg,
            placeholder_text="https://script.google.com/macros/s/AKfycb.../exec",
        )
        wh_entry.grid(row=3, column=1, padx=16, pady=6, sticky="ew")
        if DEFAULT_REPORT_BACK_WEBHOOK_URL:
            wh_entry.insert(0, DEFAULT_REPORT_BACK_WEBHOOK_URL)

        ctk.CTkLabel(dlg, text="Submitted By (Email):").grid(
            row=4, column=0, padx=16, pady=6, sticky="w"
        )
        sub_entry = ctk.CTkEntry(dlg, placeholder_text="admin@customer.com")
        sub_entry.grid(row=4, column=1, padx=16, pady=6, sticky="ew")
        if self.auth_manager.session_info:
            sub_entry.insert(0, self.auth_manager.session_info.user_principal_name)

        ctk.CTkLabel(dlg, text="Assessment Notes:").grid(
            row=5, column=0, padx=16, pady=6, sticky="w"
        )
        notes_entry = ctk.CTkEntry(
            dlg, placeholder_text="Optional notes for consultant team"
        )
        notes_entry.grid(row=5, column=1, padx=16, pady=6, sticky="ew")

        ctk.CTkLabel(dlg, text="BigQuery Project ID:").grid(
            row=6, column=0, padx=16, pady=6, sticky="w"
        )
        bqp_entry = ctk.CTkEntry(
            dlg, placeholder_text="Optional GCP Project ID override"
        )
        bqp_entry.grid(row=6, column=1, padx=16, pady=6, sticky="ew")
        if DEFAULT_BQ_PROJECT_ID:
            bqp_entry.insert(0, DEFAULT_BQ_PROJECT_ID)

        ctk.CTkLabel(dlg, text="BQ Dataset / Drive Folder:").grid(
            row=7, column=0, padx=16, pady=6, sticky="w"
        )
        ds_frame = ctk.CTkFrame(dlg, fg_color="transparent")
        ds_frame.grid(row=7, column=1, padx=16, pady=6, sticky="ew")
        ds_frame.grid_columnconfigure(0, weight=1)
        ds_frame.grid_columnconfigure(1, weight=1)
        bqd_entry = ctk.CTkEntry(ds_frame, placeholder_text="migration_discovery")
        bqd_entry.grid(row=0, column=0, padx=(0, 6), sticky="ew")
        bqd_entry.insert(0, DEFAULT_BQ_DATASET_ID or "migration_discovery")
        df_entry = ctk.CTkEntry(
            ds_frame, placeholder_text="Optional Google Drive Folder ID"
        )
        df_entry.grid(row=0, column=1, padx=(6, 0), sticky="ew")
        if DEFAULT_DRIVE_FOLDER_ID:
            df_entry.insert(0, DEFAULT_DRIVE_FOLDER_ID)

        status_box = ctk.CTkTextbox(
            dlg, height=160, font=ctk.CTkFont(family="Menlo", size=12)
        )
        status_box.grid(
            row=9, column=0, columnspan=2, padx=16, pady=(8, 14), sticky="nsew"
        )
        dlg.grid_rowconfigure(9, weight=1)
        status_box.insert("1.0", ReportExporter.build_report_back_setup_guide())

        btn_row = ctk.CTkFrame(dlg, fg_color="transparent")
        btn_row.grid(row=8, column=0, columnspan=2, padx=16, pady=6, sticky="ew")

        def _copy_gs() -> None:
            code = ReportExporter.get_google_apps_script_receiver_code()
            self.clipboard_clear()
            self.clipboard_append(code)
            status_box.delete("1.0", "end")
            status_box.insert("1.0", code)
            copy_gs_btn.configure(text="✓ Copied Code.gs to Clipboard!")

        def _send_now() -> None:
            wh = wh_entry.get().strip()
            if not wh:
                messagebox.showwarning(
                    "Webhook Relay URL Required",
                    "Paste your deployed Google Apps Script Web App URL (https://script.google.com/macros/s/.../exec) or Cloud Function URL.",
                    parent=dlg,
                )
                return
            send_btn.configure(
                state="disabled", text="⏳ Sending to Google Drive & BigQuery..."
            )

            def _worker() -> None:
                try:
                    bundle = self.bundle or TenantDiscoveryBundle()
                    plan = (
                        self.migration_plan
                        or MigrationETAEngine().build_migration_plan(bundle)
                    )
                    findings = self.findings or RiskAdvisor().analyze(bundle)
                    payload = ReportExporter.build_report_back_payload(
                        bundle=bundle,
                        checklist_rows=self.checklist_rows,
                        plan=plan,
                        findings=findings,
                        submitted_by=sub_entry.get().strip(),
                        notes=notes_entry.get().strip(),
                        app_surface="python_desktop_gui",
                        bq_project_id=bqp_entry.get().strip(),
                        bq_dataset_id=bqd_entry.get().strip() or "migration_discovery",
                        drive_folder_id=df_entry.get().strip(),
                        enable_drive=bool(drive_var.get()),
                        enable_bigquery=bool(bq_var.get()),
                    )
                    res = ReportExporter.send_report_back_webhook(wh, payload)
                    drive_info = res.get("drive", {}) if isinstance(res, dict) else {}
                    bq_info = res.get("bigquery", {}) if isinstance(res, dict) else {}
                    msg = (
                        f"✓ ASSESSMENT REPORT SENT SUCCESSFULLY!\n"
                        f"Assessment ID       : {res.get('assessmentId') or payload['metadata']['assessmentId']}\n"
                        f"Google Drive Folder : {drive_info.get('folderUrl') or 'Uploaded'}\n"
                        f"BigQuery Status     : {bq_info.get('message') or ('Streamed' if bq_info.get('streamed') else 'Completed')}\n"
                    )

                    def _ok() -> None:
                        status_box.delete("1.0", "end")
                        status_box.insert("1.0", msg)
                        if drive_info.get("folderUrl"):
                            webbrowser.open(drive_info["folderUrl"])
                        messagebox.showinfo("Report Back Complete", msg, parent=dlg)

                    self.after(0, _ok)
                except Exception as exc:
                    self.after(
                        0,
                        lambda e=exc: messagebox.showerror(
                            "Report Back Error", str(e), parent=dlg
                        ),
                    )
                finally:
                    self.after(
                        0,
                        lambda: send_btn.configure(
                            state="normal",
                            text="🚀 Send Assessment to Google Drive & BigQuery",
                        ),
                    )

            threading.Thread(target=_worker, daemon=True).start()

        send_btn = ctk.CTkButton(
            btn_row,
            text="🚀 Send Assessment to Google Drive & BigQuery",
            fg_color="#059669",
            hover_color="#047857",
            font=ctk.CTkFont(size=13, weight="bold"),
            width=340,
            command=_send_now,
        )
        send_btn.pack(side="left", padx=(0, 8))

        copy_gs_btn = ctk.CTkButton(
            btn_row,
            text="📋 Copy Google Apps Script Receiver (Code.gs)",
            fg_color="#0284c7",
            hover_color="#0369a1",
            width=290,
            command=_copy_gs,
        )
        copy_gs_btn.pack(side="left")

    # ------------------------------------------------------------------
    # Enterprise App Inspection, Registration, & Permission Revocation
    # ------------------------------------------------------------------
    @staticmethod
    def _format_sp_status_report(st: EntraServicePrincipalStatus) -> str:
        lines: List[str] = []
        lines.append(f"=== LIVE ENTRA ID ENTERPRISE APPLICATION STATUS ({st.inspected_at_iso}) ===")
        lines.append(f"Organization            : {st.organization_name} ({st.default_domain})")
        lines.append(f"Tenant ID               : {st.tenant_id}")
        lines.append(f"Enterprise App Name     : {st.display_name}")
        lines.append(f"Application (Client) ID : {st.client_id}")
        lines.append(f"Service Principal ObjID : {st.sp_object_id or 'Not Found'}")
        lines.append(
            f"Visible in Default View : {'YES (Has WindowsAzureActiveDirectoryIntegratedApp tag)' if st.has_enterprise_app_gallery_tag else 'HIDDEN UNDER DEFAULT FILTER (Switch Entra filter to All Applications or click Tag button above)'}"
        )
        lines.append(f"Direct Permissions URL  : {st.entra_permissions_blade_url}")
        lines.append(f"Direct Properties URL   : {st.entra_properties_blade_url}")
        lines.append("")
        lines.append(
            f"=== ACTIVE DELEGATED OAUTH2 PERMISSION GRANTS ({len(st.oauth2_permission_grants)}) ==="
        )
        if st.oauth2_permission_grants:
            for idx, g in enumerate(st.oauth2_permission_grants, 1):
                lines.append(
                    f"  {idx}. Grant ID: {g.get('id')} | ConsentType: {g.get('consentType')} | PrincipalId: {g.get('principalId') or 'AllPrincipals (Admin)'}"
                )
                lines.append(f"     Scopes  : {g.get('scope')}")
        else:
            lines.append("  ✓ ZERO active Delegated OAuth2 Permission Grants found!")
        lines.append("")
        lines.append(
            f"=== ACTIVE APPLICATION ROLE ASSIGNMENTS ({len(st.app_role_assignments)}) ==="
        )
        if st.app_role_assignments:
            for idx, r in enumerate(st.app_role_assignments, 1):
                lines.append(
                    f"  {idx}. Assignment ID: {r.get('id')} | Resource: {r.get('resourceDisplayName')} | RoleId: {r.get('appRoleId')}"
                )
        else:
            lines.append("  ✓ ZERO active Application Role Assignments found!")
        lines.append("")
        lines.append("=== CLIENT SELF-VERIFICATION POWERSHELL SCRIPT ===")
        lines.append(
            EntraPermissionLifecycleManager.build_verification_powershell(
                st.client_id, st.sp_object_id
            )
        )
        return "\n".join(lines)

    def _on_click_inspect_enterprise_app(self) -> None:
        if not self.auth_manager.session_info:
            messagebox.showwarning("Sign In Required", "Sign in to Microsoft Entra ID first.")
            return
        entered_cid = self.client_id_entry.get().strip()
        if entered_cid:
            self.auth_manager.client_id = entered_cid
        self.tabs.set("5. Entra Enterprise App & Offboarding Proof")

        def _worker() -> None:
            try:
                mgr = EntraPermissionLifecycleManager(self.auth_manager)
                st = mgr.inspect_enterprise_app_status()
                text = self._format_sp_status_report(st)
                self.after(0, lambda: self._set_offboarding_text(text))
            except Exception as exc:
                self.after(
                    0, lambda e=exc: messagebox.showerror("Inspection Error", str(e))
                )

        threading.Thread(target=_worker, daemon=True).start()

    def _set_offboarding_text(self, text: str) -> None:
        self.offboarding_text.delete("1.0", "end")
        self.offboarding_text.insert("1.0", text)

    def _on_click_open_entra_portal(self) -> None:
        if not self.auth_manager.session_info:
            webbrowser.open(
                "https://entra.microsoft.com/#view/Microsoft_AAD_IAM/StartboardApplicationsMenuBlade/~/AppAppsPreview"
            )
            return

        def _worker() -> None:
            try:
                mgr = EntraPermissionLifecycleManager(self.auth_manager)
                st = mgr.inspect_enterprise_app_status()
                webbrowser.open(st.entra_permissions_blade_url)
            except Exception:
                webbrowser.open(
                    "https://entra.microsoft.com/#view/Microsoft_AAD_IAM/StartboardApplicationsMenuBlade/~/AppAppsPreview"
                )

        threading.Thread(target=_worker, daemon=True).start()

    def _on_click_tag_enterprise_app(self) -> None:
        if not self.auth_manager.session_info:
            messagebox.showwarning("Sign In Required", "Sign in to Microsoft Entra ID first.")
            return

        def _worker() -> None:
            try:
                mgr = EntraPermissionLifecycleManager(self.auth_manager)
                ok = mgr.ensure_visible_in_entra_enterprise_apps()
                st = mgr.inspect_enterprise_app_status()
                text = self._format_sp_status_report(st)
                self.after(0, lambda: self._set_offboarding_text(text))
                if ok:
                    self.after(
                        0,
                        lambda: messagebox.showinfo(
                            "Enterprise App Visibility Enabled",
                            f"Added 'WindowsAzureActiveDirectoryIntegratedApp' tag to '{st.display_name}'.\n\n"
                            f"It will now appear directly under the default 'Enterprise applications' filter in Microsoft Entra Admin Center.",
                        ),
                    )
                else:
                    self.after(
                        0,
                        lambda: messagebox.showwarning(
                            "Scope Required",
                            "Tagging a Service Principal requires 'Application.ReadWrite.All' (select Scope Profile: 'permission_lifecycle' and sign in).",
                        ),
                    )
            except Exception as exc:
                self.after(0, lambda e=exc: messagebox.showerror("Error", str(e)))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_click_register_dedicated_app(self) -> None:
        if not self.auth_manager.session_info:
            messagebox.showwarning(
                "Sign In Required",
                "Sign in first (using Scope Profile 'permission_lifecycle') so the tool can create a dedicated Enterprise App in your tenant.",
            )
            return

        def _worker() -> None:
            try:
                mgr = EntraPermissionLifecycleManager(self.auth_manager)
                st = mgr.register_dedicated_enterprise_app()
                text = self._format_sp_status_report(st)

                def _done() -> None:
                    self.client_id_entry.delete(0, "end")
                    self.client_id_entry.insert(0, st.client_id)
                    self.tabs.set("5. Entra Enterprise App & Offboarding Proof")
                    self._set_offboarding_text(text)
                    messagebox.showinfo(
                        "Dedicated Enterprise App Created",
                        f"Created dedicated Enterprise Application in Entra ID:\n\n"
                        f"Name: {st.display_name}\n"
                        f"App (Client) ID: {st.client_id}\n"
                        f"Service Principal ID: {st.sp_object_id}\n\n"
                        f"The Client ID box has been updated automatically. Click 'Sign in with Microsoft (Browser SSO)' with 'Prompt Admin Consent' checked to authenticate using your dedicated Enterprise App!",
                    )

                self.after(0, _done)
            except Exception as exc:
                self.after(
                    0,
                    lambda e=exc: messagebox.showerror(
                        "Dedicated App Registration Error", str(e)
                    ),
                )

        threading.Thread(target=_worker, daemon=True).start()

    def _on_click_revoke_and_export_proof(self) -> None:
        if not self.auth_manager.session_info:
            messagebox.showwarning(
                "Sign In Required",
                "Sign in to Microsoft Entra ID first so we can query and revoke the tenant permission grants and generate the Offboarding Proof Certificate.",
            )
            return

        confirm = messagebox.askyesno(
            "Revoke Tenant Permissions & Generate Client Offboarding Proof",
            "This will:\n"
            "1. Query all active OAuth2 Permission Grants & App Role Assignments for the current Client ID in Microsoft Entra ID.\n"
            "2. Execute DELETE /v1.0/oauth2PermissionGrants/{id} for every grant (and delete the Service Principal if using a custom dedicated app).\n"
            "3. Verify via a post-revocation Graph query that 0 permissions remain.\n"
            "4. Destroy your local session cache (~/.enterprise_migration_planner_session.json).\n"
            "5. Export a formal HTML/PDF & JSON 'Client Permission Revocation & Security Offboarding Certificate'.\n\n"
            "Proceed with permission revocation and offboarding?",
        )
        if not confirm:
            return

        out_dir_str = filedialog.askdirectory(
            title="Select Folder to Save Client Permission Revocation & Offboarding Certificate"
        )
        if not out_dir_str:
            return
        out_dir = Path(out_dir_str)

        def _worker() -> None:
            try:
                mgr = EntraPermissionLifecycleManager(self.auth_manager)
                receipt = mgr.revoke_permissions_and_offboard(
                    delete_service_principal_if_custom=True,
                    clear_local_session=True,
                )
                slug = (
                    (receipt.organization_name or receipt.default_domain or receipt.tenant_id or "tenant")
                    .lower()
                    .replace(" ", "_")
                    .replace(".", "_")
                )
                html_cert = ReportExporter.export_permission_revocation_proof_html(
                    receipt,
                    out_dir / f"Permission_Revocation_Certificate_{slug}.html",
                )
                json_cert = ReportExporter.export_permission_revocation_proof_json(
                    receipt,
                    out_dir / f"Permission_Revocation_Audit_Receipt_{slug}.json",
                )

                summary_lines = [
                    f"=== CLIENT PERMISSION REVOCATION & OFFBOARDING RECEIPT ({receipt.revoked_at_iso}) ===",
                    f"Organization            : {receipt.organization_name} ({receipt.tenant_id})",
                    f"Enterprise App          : {receipt.app_display_name} ({receipt.client_id})",
                    f"Service Principal ObjID : {receipt.sp_object_id}",
                    f"Verified 0 Permissions  : {'YES (VERIFIED 0 GRANTS REMAINING)' if receipt.verified_zero_permissions else 'PARTIAL — SEE NOTE'}",
                    f"Verification Note       : {receipt.verification_note}",
                    f"Local Cache Cleared     : {receipt.local_cache_cleared}",
                    "",
                    "=== GRAPH API REVOCATION AUDIT ACTIONS ===",
                ]
                for a in receipt.revocation_actions:
                    summary_lines.append(
                        f"• {a.action_type} | {a.endpoint} -> HTTP {a.http_status} | Graph Request ID: {a.graph_request_id} | Scopes: {a.scopes_or_role}"
                    )
                summary_lines.append("")
                summary_lines.append(f"HTML Offboarding Certificate : {html_cert}")
                summary_lines.append(f"JSON Audit Receipt           : {json_cert}")
                summary_lines.append("")
                summary_lines.append(receipt.verification_powershell_script)

                def _finish() -> None:
                    self.tabs.set("5. Entra Enterprise App & Offboarding Proof")
                    self._set_offboarding_text("\n".join(summary_lines))
                    self.session_status_lbl.configure(
                        text="Status: Permissions Revoked & Signed Out",
                        text_color="#f59e0b",
                    )
                    webbrowser.open(f"file://{html_cert.resolve()}")
                    messagebox.showinfo(
                        "Offboarding Proof Generated",
                        f"{receipt.verification_note}\n\n"
                        f"Saved Offboarding Proof Deliverables:\n"
                        f"1. {html_cert.name} (Opened in browser — Print/Save as PDF for Client)\n"
                        f"2. {json_cert.name} (Audit Receipt with Microsoft Graph Correlation IDs)",
                    )

                self.after(0, _finish)
            except Exception as exc:
                self.after(
                    0,
                    lambda e=exc: messagebox.showerror("Revocation Error", str(e)),
                )

        threading.Thread(target=_worker, daemon=True).start()


