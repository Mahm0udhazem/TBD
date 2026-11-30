import os
import queue
import sys
import threading
import time
from datetime import datetime
from tkinter import filedialog, messagebox
import customtkinter as ctk
import psutil
from PIL import Image
from pathlib import Path

from core.system_controller import SystemController
from core.quarantine import QuarantineManager
from core.ransomware_shield import RansomwareShield
from core.behavioral_engine import BehavioralEngine
from core.heuristic_scanner import HeuristicScanner
from core.network_sentinel import NetworkSentinel
from core.persistence_guard import PersistenceGuard
from core.settings_manager import SettingsManager
from core.i18n import I18n

class MainWindow(ctk.CTk):
    def __init__(self):
        super().__init__()

        # Determine assets directory
        if getattr(sys, 'frozen', False):
            base_dir = Path(getattr(sys, '_MEIPASS', Path(sys.executable).parent))
        else:
            base_dir = Path(__file__).resolve().parent.parent
        self.assets_dir = base_dir / "assets"
        self.ico_file = self.assets_dir / "icon.ico"
        self.logo_file = self.assets_dir / "logo.png"

        # Set Window Icon
        if self.ico_file.exists():
            try:
                self.iconbitmap(str(self.ico_file))
            except Exception:
                pass

        # Load persisted settings
        self.settings_manager = SettingsManager()
        self.config = self.settings_manager.settings

        # Apply visual theme & language
        I18n.set_language(self.config.get("language", "en"))
        ctk.set_appearance_mode(self.config.get("theme", "Dark"))
        ctk.set_default_color_theme("blue")

        # Window Configuration - Name strictly TBD
        self.title("TBD")
        self.geometry("1120x780")
        self.minsize(1050, 720)

        # Telemetry & Status Variables
        self.threats_neutralized = 0
        self.total_scanned = 0
        self.last_scanned_result = None
        self.is_admin_mode = SystemController.is_admin()

        # Initialize Defense Engines with settings
        auto_kill = self.config.get("auto_kill", True)
        canary_locations = self.config.get("canary_locations", {})
        self._alert_queue = queue.Queue()
        self.ransomware_shield = RansomwareShield(
            alert_callback=self._on_security_alert,
            auto_kill=auto_kill,
            enabled_locations=canary_locations,
        )
        self.behavioral_engine = BehavioralEngine(alert_callback=self._on_security_alert, auto_kill=auto_kill)
        self.network_sentinel = NetworkSentinel(alert_callback=self._on_security_alert, auto_terminate=auto_kill)
        self.persistence_guard = PersistenceGuard(alert_callback=self._on_security_alert)

        # Build UI Architecture
        self._build_header()
        self._build_tabs()
        self._build_footer()

        # Apply initial text localization
        self.refresh_localized_texts()

        # Deploy Active Shields
        self.toggle_all_shields(enable=True)

        # Periodic sensors loop
        self.after(1001, self._periodic_telemetry_update)
        self.after(100, self._drain_alert_queue)

    def _build_header(self):
        self.header_frame = ctk.CTkFrame(self, fg_color="#12151e", corner_radius=12, height=85)
        self.header_frame.pack(fill="x", padx=16, pady=(12, 6))

        # Title Box
        title_box = ctk.CTkFrame(self.header_frame, fg_color="transparent")
        title_box.pack(side="left", padx=18, pady=10)

        # Display Logo Image if available
        if self.logo_file.exists():
            try:
                logo_pil = Image.open(self.logo_file)
                self.logo_image = ctk.CTkImage(light_image=logo_pil, dark_image=logo_pil, size=(52, 52))
                self.logo_lbl = ctk.CTkLabel(title_box, image=self.logo_image, text="")
                self.logo_lbl.pack(side="left", padx=(0, 14))
            except Exception:
                pass

        text_title_box = ctk.CTkFrame(title_box, fg_color="transparent")
        text_title_box.pack(side="left")

        self.title_label = ctk.CTkLabel(
            text_title_box, 
            text="TBD", 
            font=ctk.CTkFont(family="Segoe UI", size=24, weight="bold"),
            text_color="#339af0"
        )
        self.title_label.pack(anchor="w")

        self.subtitle_label = ctk.CTkLabel(
            text_title_box, 
            text="", 
            font=ctk.CTkFont(size=12),
            text_color="#868e96"
        )
        self.subtitle_label.pack(anchor="w")

        # Status & Admin Badge Box
        right_box = ctk.CTkFrame(self.header_frame, fg_color="transparent")
        right_box.pack(side="right", padx=18, pady=12)

        self.admin_badge = ctk.CTkLabel(
            right_box,
            text="",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#51cf66" if self.is_admin_mode else "#fab005"
        )
        self.admin_badge.pack(anchor="e")

        self.overall_status_label = ctk.CTkLabel(
            right_box,
            text="",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#20c997"
        )
        self.overall_status_label.pack(anchor="e")

    def _build_tabs(self):
        self.tabview = ctk.CTkTabview(self, fg_color="#161922", segmented_button_selected_color="#1971c2")
        self.tabview.pack(fill="both", expand=True, padx=16, pady=6)

        # Add tabs
        self.tab_dashboard = self.tabview.add("tab_dashboard")
        self.tab_scanner = self.tabview.add("tab_scanner")
        self.tab_processes = self.tabview.add("tab_processes")
        self.tab_logs = self.tabview.add("tab_logs")
        self.tab_quarantine = self.tabview.add("tab_quarantine")
        self.tab_settings = self.tabview.add("tab_settings")

        self._setup_dashboard_tab()
        self._setup_scanner_tab()
        self._setup_processes_tab()
        self._setup_logs_tab()
        self._setup_quarantine_tab()
        self._setup_settings_tab()

    def _setup_dashboard_tab(self):
        # KPI Cards
        kpi_frame = ctk.CTkFrame(self.tab_dashboard, fg_color="transparent")
        kpi_frame.pack(fill="x", pady=8)

        self.card_threats_lbl, self.card_threats_val = self._create_kpi_card(kpi_frame, "kpi_threats", "0", "#ff6b6b")
        self.card_canaries_lbl, self.card_canaries_val = self._create_kpi_card(kpi_frame, "kpi_canaries", "0", "#339af0")
        self.card_procs_lbl, self.card_procs_val = self._create_kpi_card(kpi_frame, "kpi_processes", "0", "#51cf66")
        self.card_quar_lbl, self.card_quar_val = self._create_kpi_card(kpi_frame, "kpi_quarantine", "0", "#fcc419")

        # Shields Container
        self.shields_container = ctk.CTkFrame(self.tab_dashboard, fg_color="#1d212d", corner_radius=10)
        self.shields_container.pack(fill="x", pady=8, padx=6)

        self.shields_header_lbl = ctk.CTkLabel(
            self.shields_container,
            text="",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="#dee2e6"
        )
        self.shields_header_lbl.pack(anchor="w", padx=16, pady=(10, 4))

        # Shields List Frame
        s_list = ctk.CTkFrame(self.shields_container, fg_color="transparent")
        s_list.pack(fill="x", padx=16, pady=(0, 10))

        # 1. Behavioral Shield
        self.sw_behavioral = ctk.CTkSwitch(s_list, text="", font=ctk.CTkFont(weight="bold"), command=self._on_toggle_behavioral)
        self.sw_behavioral.select()
        self.sw_behavioral.grid(row=0, column=0, sticky="w", pady=(6, 1))
        self.desc_behavioral = ctk.CTkLabel(s_list, text="", font=ctk.CTkFont(size=11), text_color="#adb5bd", wraplength=480, justify="left")
        self.desc_behavioral.grid(row=1, column=0, sticky="w", padx=30, pady=(0, 6))

        # 2. Ransomware Decoys
        self.sw_ransomware = ctk.CTkSwitch(s_list, text="", font=ctk.CTkFont(weight="bold"), command=self._on_toggle_ransomware)
        self.sw_ransomware.select()
        self.sw_ransomware.grid(row=0, column=1, sticky="w", pady=(6, 1), padx=(20, 0))
        self.desc_ransomware = ctk.CTkLabel(s_list, text="", font=ctk.CTkFont(size=11), text_color="#adb5bd", wraplength=480, justify="left")
        self.desc_ransomware.grid(row=1, column=1, sticky="w", padx=(50, 0), pady=(0, 6))

        # 3. Network Sentinel
        self.sw_network = ctk.CTkSwitch(s_list, text="", font=ctk.CTkFont(weight="bold"), command=self._on_toggle_network)
        self.sw_network.select()
        self.sw_network.grid(row=2, column=0, sticky="w", pady=(6, 1))
        self.desc_network = ctk.CTkLabel(s_list, text="", font=ctk.CTkFont(size=11), text_color="#adb5bd", wraplength=480, justify="left")
        self.desc_network.grid(row=3, column=0, sticky="w", padx=30, pady=(0, 6))

        # 4. Persistence Guard
        self.sw_persistence = ctk.CTkSwitch(s_list, text="", font=ctk.CTkFont(weight="bold"), command=self._on_toggle_persistence)
        self.sw_persistence.select()
        self.sw_persistence.grid(row=2, column=1, sticky="w", pady=(6, 1), padx=(20, 0))
        self.desc_persistence = ctk.CTkLabel(s_list, text="", font=ctk.CTkFont(size=11), text_color="#adb5bd", wraplength=480, justify="left")
        self.desc_persistence.grid(row=3, column=1, sticky="w", padx=(50, 0), pady=(0, 6))

        # Actions Container
        self.actions_container = ctk.CTkFrame(self.tab_dashboard, fg_color="#1d212d", corner_radius=10)
        self.actions_container.pack(fill="both", expand=True, pady=8, padx=6)

        self.actions_header_lbl = ctk.CTkLabel(
            self.actions_container,
            text="",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="#dee2e6"
        )
        self.actions_header_lbl.pack(anchor="w", padx=16, pady=(10, 4))

        act_btn_box = ctk.CTkFrame(self.actions_container, fg_color="transparent")
        act_btn_box.pack(fill="x", padx=16, pady=8)

        self.btn_isolate = ctk.CTkButton(
            act_btn_box,
            text="",
            fg_color="#c92a2a",
            hover_color="#a61e1e",
            font=ctk.CTkFont(size=13, weight="bold"),
            height=42,
            command=self._execute_host_isolation
        )
        self.btn_isolate.pack(side="left", expand=True, padx=6)

        self.btn_restore = ctk.CTkButton(
            act_btn_box,
            text="",
            fg_color="#2b8a3e",
            hover_color="#236b31",
            font=ctk.CTkFont(size=13, weight="bold"),
            height=42,
            command=self._execute_network_restore
        )
        self.btn_restore.pack(side="left", expand=True, padx=6)

        self.btn_refresh_canaries = ctk.CTkButton(
            act_btn_box,
            text="",
            fg_color="#1864ab",
            hover_color="#144d85",
            font=ctk.CTkFont(size=13, weight="bold"),
            height=42,
            command=self._refresh_canaries
        )
        self.btn_refresh_canaries.pack(side="left", expand=True, padx=6)

    def _create_kpi_card(self, parent, title_key: str, val_key: str, accent: str):
        card = ctk.CTkFrame(parent, fg_color="#1d212d", corner_radius=10, height=85)
        card.pack(side="left", expand=True, fill="both", padx=5)

        t_lbl = ctk.CTkLabel(card, text=I18n.t(title_key), font=ctk.CTkFont(size=11, weight="bold"), text_color="#adb5bd")
        t_lbl.pack(anchor="center", pady=(10, 2))

        val_text = I18n.t(val_key, val_key) if val_key.startswith("kpi_") else val_key
        val_lbl = ctk.CTkLabel(card, text=val_text, font=ctk.CTkFont(size=20, weight="bold"), text_color=accent)
        val_lbl.pack(anchor="center", pady=(0, 10))
        return t_lbl, val_lbl

    def _setup_scanner_tab(self):
        container = ctk.CTkFrame(self.tab_scanner, fg_color="transparent")
        container.pack(fill="both", expand=True, padx=8, pady=8)

        bar = ctk.CTkFrame(container, fg_color="#1d212d", corner_radius=10)
        bar.pack(fill="x", pady=(0, 10))

        self.scan_entry = ctk.CTkEntry(
            bar,
            font=ctk.CTkFont(size=13),
            height=40
        )
        self.scan_entry.pack(side="left", fill="x", expand=True, padx=(12, 6), pady=12)

        self.btn_browse = ctk.CTkButton(
            bar,
            text="",
            width=115,
            height=40,
            font=ctk.CTkFont(weight="bold"),
            command=self._browse_scan_file
        )
        self.btn_browse.pack(side="left", padx=6, pady=12)

        self.btn_scan = ctk.CTkButton(
            bar,
            text="",
            width=130,
            height=40,
            fg_color="#2b8a3e",
            hover_color="#236b31",
            font=ctk.CTkFont(weight="bold"),
            command=self._run_heuristic_scan
        )
        self.btn_scan.pack(side="left", padx=(6, 12), pady=12)

        # Results Display
        self.scan_res_box = ctk.CTkFrame(container, fg_color="#1d212d", corner_radius=10)
        self.scan_res_box.pack(fill="both", expand=True)

        res_head = ctk.CTkFrame(self.scan_res_box, fg_color="transparent")
        res_head.pack(fill="x", padx=16, pady=10)

        self.scan_verdict_badge = ctk.CTkLabel(
            res_head,
            text="",
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color="#868e96"
        )
        self.scan_verdict_badge.pack(side="left")

        self.btn_quarantine_scan = ctk.CTkButton(
            res_head,
            text="",
            fg_color="#c92a2a",
            hover_color="#a61e1e",
            font=ctk.CTkFont(weight="bold"),
            state="disabled",
            command=self._quarantine_current_scanned_file
        )
        self.btn_quarantine_scan.pack(side="right")

        self.scan_details_text = ctk.CTkTextbox(
            self.scan_res_box,
            font=ctk.CTkFont(family="Consolas", size=13),
            fg_color="#101217"
        )
        self.scan_details_text.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        self.scan_details_text.configure(state="disabled")

    def _setup_processes_tab(self):
        container = ctk.CTkFrame(self.tab_processes, fg_color="transparent")
        container.pack(fill="both", expand=True, padx=8, pady=8)

        top_bar = ctk.CTkFrame(container, fg_color="transparent")
        top_bar.pack(fill="x", pady=(0, 6))

        self.proc_title_lbl = ctk.CTkLabel(
            top_bar,
            text="",
            font=ctk.CTkFont(size=14, weight="bold")
        )
        self.proc_title_lbl.pack(side="left")

        self.btn_refresh_proc = ctk.CTkButton(
            top_bar,
            text="",
            width=150,
            font=ctk.CTkFont(weight="bold"),
            command=self._refresh_process_list
        )
        self.btn_refresh_proc.pack(side="right")

        self.proc_textbox = ctk.CTkTextbox(
            container,
            font=ctk.CTkFont(family="Consolas", size=12),
            fg_color="#101217"
        )
        self.proc_textbox.pack(fill="both", expand=True)
        self.after(500, self._refresh_process_list)

    def _setup_logs_tab(self):
        container = ctk.CTkFrame(self.tab_logs, fg_color="transparent")
        container.pack(fill="both", expand=True, padx=8, pady=8)

        top_bar = ctk.CTkFrame(container, fg_color="transparent")
        top_bar.pack(fill="x", pady=(0, 6))

        self.logs_title_lbl = ctk.CTkLabel(
            top_bar,
            text="",
            font=ctk.CTkFont(size=14, weight="bold")
        )
        self.logs_title_lbl.pack(side="left")

        self.btn_clear_logs = ctk.CTkButton(
            top_bar,
            text="",
            width=110,
            command=self._clear_logs
        )
        self.btn_clear_logs.pack(side="right")

        self.log_textbox = ctk.CTkTextbox(
            container,
            font=ctk.CTkFont(family="Consolas", size=12),
            fg_color="#0b0d11",
            text_color="#51cf66"
        )
        self.log_textbox.pack(fill="both", expand=True)

    def _setup_quarantine_tab(self):
        container = ctk.CTkFrame(self.tab_quarantine, fg_color="transparent")
        container.pack(fill="both", expand=True, padx=8, pady=8)

        top_bar = ctk.CTkFrame(container, fg_color="transparent")
        top_bar.pack(fill="x", pady=(0, 6))

        self.quarantine_title_lbl = ctk.CTkLabel(
            top_bar,
            text="",
            font=ctk.CTkFont(size=14, weight="bold")
        )
        self.quarantine_title_lbl.pack(side="left")

        self.btn_refresh_vault = ctk.CTkButton(
            top_bar,
            text="",
            width=130,
            command=self._refresh_quarantine_view
        )
        self.btn_refresh_vault.pack(side="right")

        self.quarantine_textbox = ctk.CTkTextbox(
            container,
            font=ctk.CTkFont(family="Consolas", size=12),
            fg_color="#101217"
        )
        self.quarantine_textbox.pack(fill="both", expand=True)
        self.after(800, self._refresh_quarantine_view)

    def _setup_settings_tab(self):
        """Builds a full-featured settings page for complete system control."""
        self.settings_scroll = ctk.CTkScrollableFrame(self.tab_settings, fg_color="transparent")
        self.settings_scroll.pack(fill="both", expand=True, padx=12, pady=12)

        # Title
        self.set_title_lbl = ctk.CTkLabel(
            self.settings_scroll,
            text="",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#dee2e6"
        )
        self.set_title_lbl.pack(anchor="w", pady=(0, 12))

        # --- Section 1: General & Startup ---
        sec1 = ctk.CTkFrame(self.settings_scroll, fg_color="#1d212d", corner_radius=10)
        sec1.pack(fill="x", pady=6)

        self.sec1_lbl = ctk.CTkLabel(sec1, text="", font=ctk.CTkFont(size=13, weight="bold"), text_color="#4dabf7")
        self.sec1_lbl.pack(anchor="w", padx=16, pady=(10, 4))

        # Auto-start switch
        self.set_autostart_sw = ctk.CTkSwitch(sec1, text="", font=ctk.CTkFont(weight="bold"))
        if self.config.get("auto_start", True):
            self.set_autostart_sw.select()
        else:
            self.set_autostart_sw.deselect()
        self.set_autostart_sw.pack(anchor="w", padx=16, pady=(6, 2))

        self.set_autostart_desc = ctk.CTkLabel(sec1, text="", font=ctk.CTkFont(size=11), text_color="#868e96")
        self.set_autostart_desc.pack(anchor="w", padx=45, pady=(0, 8))

        # Language Selector
        lang_row = ctk.CTkFrame(sec1, fg_color="transparent")
        lang_row.pack(fill="x", padx=16, pady=6)
        self.set_lang_lbl = ctk.CTkLabel(lang_row, text="", font=ctk.CTkFont(weight="bold"))
        self.set_lang_lbl.pack(side="left")
        self.set_lang_menu = ctk.CTkOptionMenu(
            lang_row,
            values=["English", "العربية (Arabic)"],
            command=self._on_language_changed,
            width=180
        )
        curr_lang = self.config.get("language", "en")
        self.set_lang_menu.set("العربية (Arabic)" if curr_lang == "ar" else "English")
        self.set_lang_menu.pack(side="right")

        # Theme Selector
        theme_row = ctk.CTkFrame(sec1, fg_color="transparent")
        theme_row.pack(fill="x", padx=16, pady=(6, 12))
        self.set_theme_lbl = ctk.CTkLabel(theme_row, text="", font=ctk.CTkFont(weight="bold"))
        self.set_theme_lbl.pack(side="left")
        self.set_theme_menu = ctk.CTkOptionMenu(
            theme_row,
            values=["Dark", "Light", "System"],
            command=self._on_theme_changed,
            width=180
        )
        self.set_theme_menu.set(self.config.get("theme", "Dark"))
        self.set_theme_menu.pack(side="right")

        # --- Section 2: Autonomous Defense Behavior ---
        sec2 = ctk.CTkFrame(self.settings_scroll, fg_color="#1d212d", corner_radius=10)
        sec2.pack(fill="x", pady=6)

        self.sec2_lbl = ctk.CTkLabel(sec2, text="", font=ctk.CTkFont(size=13, weight="bold"), text_color="#4dabf7")
        self.sec2_lbl.pack(anchor="w", padx=16, pady=(10, 4))

        self.set_autokill_sw = ctk.CTkSwitch(sec2, text="", font=ctk.CTkFont(weight="bold"))
        if self.config.get("auto_kill", True):
            self.set_autokill_sw.select()
        else:
            self.set_autokill_sw.deselect()
        self.set_autokill_sw.pack(anchor="w", padx=16, pady=(6, 2))

        self.set_autokill_desc = ctk.CTkLabel(sec2, text="", font=ctk.CTkFont(size=11), text_color="#868e96")
        self.set_autokill_desc.pack(anchor="w", padx=45, pady=(0, 8))

        # Sensitivity Dropdown
        sens_row = ctk.CTkFrame(sec2, fg_color="transparent")
        sens_row.pack(fill="x", padx=16, pady=(6, 12))
        self.set_sens_lbl = ctk.CTkLabel(sens_row, text="", font=ctk.CTkFont(weight="bold"))
        self.set_sens_lbl.pack(side="left")
        self.set_sens_menu = ctk.CTkOptionMenu(
            sens_row,
            values=["Normal", "High", "Strict"],
            width=180
        )
        self.set_sens_menu.set(self.config.get("sensitivity", "Normal"))
        self.set_sens_menu.pack(side="right")

        # --- Section 3: Canary Traps Decoys ---
        sec3 = ctk.CTkFrame(self.settings_scroll, fg_color="#1d212d", corner_radius=10)
        sec3.pack(fill="x", pady=6)

        self.sec3_lbl = ctk.CTkLabel(sec3, text="", font=ctk.CTkFont(size=13, weight="bold"), text_color="#4dabf7")
        self.sec3_lbl.pack(anchor="w", padx=16, pady=(10, 4))

        can_locs = self.config.get("canary_locations", {})
        self.cb_can_desktop = ctk.CTkCheckBox(sec3, text="")
        if can_locs.get("desktop", True): self.cb_can_desktop.select()
        self.cb_can_desktop.pack(anchor="w", padx=16, pady=4)

        self.cb_can_docs = ctk.CTkCheckBox(sec3, text="")
        if can_locs.get("documents", True): self.cb_can_docs.select()
        self.cb_can_docs.pack(anchor="w", padx=16, pady=4)

        self.cb_can_down = ctk.CTkCheckBox(sec3, text="")
        if can_locs.get("downloads", True): self.cb_can_down.select()
        self.cb_can_down.pack(anchor="w", padx=16, pady=4)

        self.cb_can_pics = ctk.CTkCheckBox(sec3, text="")
        if can_locs.get("pictures", True): self.cb_can_pics.select()
        self.cb_can_pics.pack(anchor="w", padx=16, pady=(4, 12))

        # Bottom Buttons (Save / Reset)
        btn_row = ctk.CTkFrame(self.settings_scroll, fg_color="transparent")
        btn_row.pack(fill="x", pady=(12, 6))

        self.btn_save_settings = ctk.CTkButton(
            btn_row,
            text="",
            fg_color="#2b8a3e",
            hover_color="#236b31",
            font=ctk.CTkFont(weight="bold"),
            height=40,
            command=self._save_settings_action
        )
        self.btn_save_settings.pack(side="left", padx=6, expand=True)

        self.btn_reset_settings = ctk.CTkButton(
            btn_row,
            text="",
            fg_color="#495057",
            hover_color="#343a40",
            font=ctk.CTkFont(weight="bold"),
            height=40,
            command=self._reset_settings_action
        )
        self.btn_reset_settings.pack(side="left", padx=6, expand=True)

    def _build_footer(self):
        self.footer = ctk.CTkFrame(self, fg_color="#12151e", height=32)
        self.footer.pack(fill="x", side="bottom")

        self.telemetry_label = ctk.CTkLabel(
            self.footer,
            text="Telemetry: Online",
            font=ctk.CTkFont(size=11),
            text_color="#868e96"
        )
        self.telemetry_label.pack(side="left", padx=16, pady=3)

        info_lbl = ctk.CTkLabel(
            self.footer,
            text="TBD - Endpoint Defense Sentinel",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color="#adb5bd"
        )
        info_lbl.pack(side="right", padx=16, pady=3)

    # ---------------- Dynamic Localization Refresher ----------------
    def _get_font(self, size: int = 13, weight: str = "normal", family: str = None) -> ctk.CTkFont:
        """Returns a font appropriate for the current language."""
        if family:
            return ctk.CTkFont(family=family, size=size, weight=weight)
        if I18n.is_rtl():
            return ctk.CTkFont(family="Segoe UI", size=size, weight=weight)
        return ctk.CTkFont(family="Segoe UI", size=size, weight=weight)

    def _apply_rtl_layout(self):
        """Adjusts widget anchoring and justification for RTL/LTR."""
        is_rtl = I18n.is_rtl()
        anchor = "e" if is_rtl else "w"
        justify = "right" if is_rtl else "left"

        # Header alignment
        self.subtitle_label.configure(anchor=anchor, justify=justify)
        self.admin_badge.configure(anchor="w" if is_rtl else "e")

        # Shield descriptions wraplength + justify
        for desc in [self.desc_behavioral, self.desc_ransomware, self.desc_network, self.desc_persistence]:
            desc.configure(justify=justify, wraplength=480)

        # Settings section labels
        for lbl in [self.set_title_lbl, self.sec1_lbl, self.sec2_lbl, self.sec3_lbl]:
            lbl.configure(anchor=anchor, justify=justify)

        # Settings descriptions
        self.set_autostart_desc.configure(anchor=anchor, justify=justify)
        self.set_autokill_desc.configure(anchor=anchor, justify=justify)

    def refresh_localized_texts(self):
        """Updates all interface strings according to current language."""
        is_rtl = I18n.is_rtl()
        bold_font = self._get_font(weight="bold")
        desc_font = self._get_font(size=11)
        # Header
        self.subtitle_label.configure(text=I18n.t("app_subtitle"))
        self.admin_badge.configure(text=I18n.t("admin_active") if self.is_admin_mode else I18n.t("admin_limited"))
        self.overall_status_label.configure(text=I18n.t("status_secure"))

        # Tab headers - guard against changes in customtkinter internals.
        try:
            buttons = self.tabview._segmented_button._buttons_dict
            for key in ("tab_dashboard", "tab_scanner", "tab_processes",
                        "tab_logs", "tab_quarantine", "tab_settings"):
                if key in buttons:
                    buttons[key].configure(text=I18n.t(key))
        except (AttributeError, KeyError, TypeError):
            pass

        # KPI labels
        self.card_threats_lbl.configure(text=I18n.t("kpi_threats"))
        self.card_canaries_lbl.configure(text=I18n.t("kpi_canaries"))
        self.card_canaries_val.configure(text=str(self.ransomware_shield.get_canary_count()))
        self.card_procs_lbl.configure(text=I18n.t("kpi_processes"))
        self.card_quar_lbl.configure(text=I18n.t("kpi_quarantine"))

        # Shields
        self.shields_header_lbl.configure(text=I18n.t("shields_title"))
        self.sw_behavioral.configure(text=I18n.t("sh_behavioral_title"))
        self.desc_behavioral.configure(text=I18n.t("sh_behavioral_desc"))
        self.sw_ransomware.configure(text=I18n.t("sh_ransomware_title"))
        self.desc_ransomware.configure(text=I18n.t("sh_ransomware_desc"))
        self.sw_network.configure(text=I18n.t("sh_network_title"))
        self.desc_network.configure(text=I18n.t("sh_network_desc"))
        self.sw_persistence.configure(text=I18n.t("sh_persistence_title"))
        self.desc_persistence.configure(text=I18n.t("sh_persistence_desc"))

        # Actions
        self.actions_header_lbl.configure(text=I18n.t("actions_title"))
        self.btn_isolate.configure(text=I18n.t("btn_isolate"))
        self.btn_restore.configure(text=I18n.t("btn_restore"))
        self.btn_refresh_canaries.configure(text=I18n.t("btn_refresh_canaries"))

        # Scanner
        self.scan_entry.configure(placeholder_text=I18n.t("scan_placeholder"))
        self.btn_browse.configure(text=I18n.t("btn_browse"))
        self.btn_scan.configure(text=I18n.t("btn_scan"))
        self.scan_verdict_badge.configure(text=I18n.t("scan_ready"))
        self.btn_quarantine_scan.configure(text=I18n.t("btn_quarantine_scan"))

        # Processes
        self.proc_title_lbl.configure(text=I18n.t("proc_title"))
        self.btn_refresh_proc.configure(text=I18n.t("btn_refresh_proc"))

        # Logs
        self.logs_title_lbl.configure(text=I18n.t("logs_title"))
        self.btn_clear_logs.configure(text=I18n.t("btn_clear_logs"))

        # Quarantine
        self.quarantine_title_lbl.configure(text=I18n.t("quarantine_title"))
        self.btn_refresh_vault.configure(text=I18n.t("btn_refresh_vault"))

        # Settings
        self.set_title_lbl.configure(text=I18n.t("settings_title"))
        self.sec1_lbl.configure(text=I18n.t("settings_section_general"))
        self.set_autostart_sw.configure(text=I18n.t("settings_autostart"))
        self.set_autostart_desc.configure(text=I18n.t("settings_autostart_desc"))
        self.set_lang_lbl.configure(text=I18n.t("settings_language"))
        self.set_theme_lbl.configure(text=I18n.t("settings_theme"))

        self.sec2_lbl.configure(text=I18n.t("settings_section_defense"))
        self.set_autokill_sw.configure(text=I18n.t("settings_autokill"))
        self.set_autokill_desc.configure(text=I18n.t("settings_autokill_desc"))
        self.set_sens_lbl.configure(text=I18n.t("settings_sensitivity"))

        self.sec3_lbl.configure(text=I18n.t("settings_section_canary"))
        self.cb_can_desktop.configure(text=I18n.t("canary_desktop"))
        self.cb_can_docs.configure(text=I18n.t("canary_documents"))
        self.cb_can_down.configure(text=I18n.t("canary_downloads"))
        self.cb_can_pics.configure(text=I18n.t("canary_pictures"))

        self.btn_save_settings.configure(text=I18n.t("btn_save_settings"))
        self.btn_reset_settings.configure(text=I18n.t("btn_reset_settings"))

        # Apply RTL/LTR layout
        self._apply_rtl_layout()

    def _on_language_changed(self, choice: str):
        selected_lang = "ar" if "Arabic" in choice or "العربية" in choice else "en"
        I18n.set_language(selected_lang)
        self.config["language"] = selected_lang
        self.refresh_localized_texts()

    def _on_theme_changed(self, choice: str):
        ctk.set_appearance_mode(choice)
        self.config["theme"] = choice

    def _apply_runtime_settings(self):
        """Push the current configuration into the running engines."""
        auto_kill = bool(self.config.get("auto_kill", True))
        self.behavioral_engine.auto_kill = auto_kill
        self.network_sentinel.auto_terminate = auto_kill
        self.ransomware_shield.auto_kill = auto_kill
        was_running = self.ransomware_shield.is_running
        self.ransomware_shield.apply_locations(self.config.get("canary_locations", {}))
        if was_running:
            self.ransomware_shield.stop()
            self.ransomware_shield.start()
        self.card_canaries_val.configure(text=str(self.ransomware_shield.get_canary_count()))

    def _save_settings_action(self):
        self.config["auto_start"] = bool(self.set_autostart_sw.get())
        self.config["auto_kill"] = bool(self.set_autokill_sw.get())
        self.config["sensitivity"] = self.set_sens_menu.get()
        self.config["canary_locations"] = {
            "desktop": bool(self.cb_can_desktop.get()),
            "documents": bool(self.cb_can_docs.get()),
            "downloads": bool(self.cb_can_down.get()),
            "pictures": bool(self.cb_can_pics.get())
        }

        self._apply_runtime_settings()
        saved = self.settings_manager.save_settings(self.config)
        autostart_ok, detail = self.settings_manager.autostart_status
        if not saved or (self.config["auto_start"] and not autostart_ok):
            messagebox.showwarning("TBD", detail or "Settings could not be saved.")
            self.log_event("ERROR", detail or "Settings could not be saved.")
            return
        messagebox.showinfo("TBD", I18n.t("settings_saved_msg"))
        self.log_event("SETTINGS", I18n.t("settings_saved_msg"))

    def _reset_settings_action(self):
        self.config = self.settings_manager.reset_to_defaults()
        I18n.set_language(self.config["language"])
        ctk.set_appearance_mode(self.config["theme"])
        self.refresh_localized_texts()

        if self.config["auto_start"]:
            self.set_autostart_sw.select()
        else:
            self.set_autostart_sw.deselect()

        if self.config["auto_kill"]:
            self.set_autokill_sw.select()
        else:
            self.set_autokill_sw.deselect()

        self.set_sens_menu.set(self.config["sensitivity"])
        self.set_lang_menu.set(
            "العربية (Arabic)" if self.config["language"] == "ar" else "English"
        )
        locations = self.config.get("canary_locations", {})
        for checkbox, key in (
            (self.cb_can_desktop, "desktop"),
            (self.cb_can_docs, "documents"),
            (self.cb_can_down, "downloads"),
            (self.cb_can_pics, "pictures"),
        ):
            if locations.get(key, True):
                checkbox.select()
            else:
                checkbox.deselect()

        self._apply_runtime_settings()
        messagebox.showinfo("TBD", I18n.t("settings_reset_msg"))
        self.log_event("SETTINGS", I18n.t("settings_reset_msg"))

    # ---------------- Security Alerts & Telemetry ----------------
    def _on_security_alert(self, category: str, message: str, extra: dict = None):
        # Worker threads never touch Tk widgets. They only enqueue the event.
        self._alert_queue.put((category, message, extra))

    def _drain_alert_queue(self):
        try:
            while True:
                category, message, extra = self._alert_queue.get_nowait()
                self.threats_neutralized += 1
                self._handle_alert_ui(category, message, extra)
        except queue.Empty:
            pass
        self.after(100, self._drain_alert_queue)

    def _handle_alert_ui(self, category: str, message: str, extra: dict = None):
        self.card_threats_val.configure(text=str(self.threats_neutralized))
        self.overall_status_label.configure(text=I18n.t("status_threat"), text_color="#ff6b6b")
        self.log_event(category, message)

    def log_event(self, category: str, message: str):
        self.log_textbox.configure(state="normal")
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_textbox.insert("end", f"[{ts}] [{category}] {message}\n")
        self.log_textbox.see("end")
        self.log_textbox.configure(state="disabled")

    def _clear_logs(self):
        self.log_textbox.configure(state="normal")
        self.log_textbox.delete("0.0", "end")
        self.log_textbox.configure(state="disabled")

    # ---------------- Shields Toggle ----------------
    def toggle_all_shields(self, enable: bool = True):
        if enable:
            self.behavioral_engine.start()
            self.ransomware_shield.start()
            self.network_sentinel.start()
            self.persistence_guard.start()
            self.log_event("SENTINEL", "TBD: All real-time shields deployed.")
        else:
            self.behavioral_engine.stop()
            self.ransomware_shield.stop()
            self.network_sentinel.stop()
            self.persistence_guard.stop()

    def _on_toggle_behavioral(self):
        if self.sw_behavioral.get() == 1:
            self.behavioral_engine.start()
            self.log_event("SHIELD", "Behavioral Shield: ACTIVE")
        else:
            self.behavioral_engine.stop()
            self.log_event("WARNING", "Behavioral Shield: SUSPENDED")

    def _on_toggle_ransomware(self):
        if self.sw_ransomware.get() == 1:
            self.ransomware_shield.start()
            self.log_event("SHIELD", "Ransomware Traps: ACTIVE")
        else:
            self.ransomware_shield.stop()
            self.log_event("WARNING", "Ransomware Traps: SUSPENDED")

    def _on_toggle_network(self):
        if self.sw_network.get() == 1:
            self.network_sentinel.start()
            self.log_event("SHIELD", "Network Sentinel: ACTIVE")
        else:
            self.network_sentinel.stop()
            self.log_event("WARNING", "Network Sentinel: SUSPENDED")

    def _on_toggle_persistence(self):
        if self.sw_persistence.get() == 1:
            self.persistence_guard.start()
            self.log_event("SHIELD", "Persistence Guard: ACTIVE")
        else:
            self.persistence_guard.stop()
            self.log_event("WARNING", "Persistence Guard: SUSPENDED")

    def _refresh_canaries(self):
        self.ransomware_shield.plant_canaries()
        count = self.ransomware_shield.get_canary_count()
        self.card_canaries_val.configure(text=str(count))
        self.log_event("CANARY", f"Decoy canaries re-verified: {count} folder(s).")
        messagebox.showinfo("TBD", f"{count} folder(s) protected.")

    # ---------------- Host Isolation ----------------
    def _execute_host_isolation(self):
        confirm = messagebox.askyesno(
            I18n.t("confirm_isolation_title"),
            I18n.t("confirm_isolation_msg")
        )
        if not confirm:
            return

        success, msg = SystemController.isolate_network()
        if success:
            self.overall_status_label.configure(text=I18n.t("status_isolated"), text_color="#ff6b6b")
            self.log_event("AIR-GAP", msg)
            messagebox.showwarning("TBD", I18n.t("isolation_success"))
        else:
            self.log_event("ERROR", msg)
            messagebox.showerror("TBD", msg)

    def _execute_network_restore(self):
        success, msg = SystemController.restore_network()
        if success:
            self.overall_status_label.configure(text=I18n.t("status_secure"), text_color="#20c997")
            self.log_event("NETWORK", msg)
            messagebox.showinfo("TBD", I18n.t("restore_success"))
        else:
            self.log_event("ERROR", msg)
            messagebox.showerror("TBD", msg)

    # ---------------- File Scanner ----------------
    def _browse_scan_file(self):
        filename = filedialog.askopenfilename(title="TBD - Select Target File")
        if filename:
            self.scan_entry.delete(0, "end")
            self.scan_entry.insert(0, filename)

    def _run_heuristic_scan(self):
        target = self.scan_entry.get().strip()
        if not target or not os.path.exists(target):
            messagebox.showerror("TBD", "Target file not found.")
            return

        self.btn_quarantine_scan.configure(state="disabled")
        self.scan_verdict_badge.configure(text="Scanning...", text_color="#fab005")
        threading.Thread(target=self._scan_thread_worker, args=(target,), daemon=True).start()

    def _scan_thread_worker(self, filepath: str):
        result = HeuristicScanner.scan_file(
            filepath, self.config.get("sensitivity", "Normal")
        )
        self.last_scanned_result = result
        try:
            self.after(0, lambda: self._display_scan_result(result))
        except RuntimeError:
            pass

    def _display_scan_result(self, res: dict):
        if "error" in res:
            self.scan_verdict_badge.configure(text="ERROR", text_color="#ff6b6b")
            return

        verdict = res["verdict"]
        color = "#ff6b6b" if verdict == "MALICIOUS" else ("#fab005" if verdict == "SUSPICIOUS" else "#51cf66")
        self.scan_verdict_badge.configure(text=f"VERDICT: {verdict} (Risk: {res['risk_score']}/100)", text_color=color)

        if verdict in ("MALICIOUS", "SUSPICIOUS"):
            self.btn_quarantine_scan.configure(state="normal")
        else:
            self.btn_quarantine_scan.configure(state="disabled")

        out = []
        out.append(f"TARGET:          {res['filename']} ({res['filepath']})")
        out.append(f"SHA-256:         {res['sha256']}")
        out.append(f"SHANNON ENTROPY: {res['overall_entropy']} / 8.0")
        out.append(f"IS PE BINARY:    {'YES' if res['is_pe'] else 'NO'}")
        out.append("-" * 75)
        for f in res.get("findings", []):
            out.append(f"  [!] {f}")

        self.scan_details_text.configure(state="normal")
        self.scan_details_text.delete("0.0", "end")
        self.scan_details_text.insert("0.0", "\n".join(out))
        self.scan_details_text.configure(state="disabled")

    def _quarantine_current_scanned_file(self):
        if not self.last_scanned_result or "filepath" not in self.last_scanned_result:
            return
        target_file = self.last_scanned_result["filepath"]
        threat_name = f"Heuristic.{self.last_scanned_result['verdict']}.Risk{self.last_scanned_result['risk_score']}"
        success, msg = QuarantineManager.quarantine_file(target_file, threat_name, "Scanner")
        if success:
            messagebox.showinfo("TBD", msg)
            self.btn_quarantine_scan.configure(state="disabled")
            self._refresh_quarantine_view()
        else:
            messagebox.showerror("TBD", msg)

    # ---------------- Process Explorer ----------------
    def _refresh_process_list(self):
        threading.Thread(target=self._process_list_worker, daemon=True).start()

    def _process_list_worker(self):
        lines = []
        lines.append(f"{'PID':<8} {'NAME':<28} {'CPU%':<8} {'RAM%':<8} {'RISK SCORE':<12}")
        lines.append("=" * 75)

        procs_data = []
        for proc in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent']):
            try:
                score, _ = self.behavioral_engine.evaluate_process(proc)
                p_name = proc.info.get('name', 'N/A')
                p_pid = proc.info.get('pid', 0)
                cpu = proc.info.get('cpu_percent') or 0.0
                mem = proc.info.get('memory_percent') or 0.0
                procs_data.append((p_pid, p_name, cpu, mem, score))
            except Exception:
                continue

        procs_data.sort(key=lambda x: x[4], reverse=True)

        for pid, name, cpu, mem, score in procs_data[:80]:
            tag = f"[HIGH: {score}]" if score >= 70 else (f"[MED: {score}]" if score >= 35 else f"[CLEAN: {score}]")
            lines.append(f"{pid:<8} {name[:26]:<28} {cpu:<8.1f} {mem:<8.1f} {tag:<12}")

        text_content = "\n".join(lines)
        try:
            self.after(0, lambda: self._update_process_textbox(text_content))
        except RuntimeError:
            pass

    def _update_process_textbox(self, text_content: str):
        self.proc_textbox.configure(state="normal")
        self.proc_textbox.delete("0.0", "end")
        self.proc_textbox.insert("0.0", text_content)
        self.proc_textbox.configure(state="disabled")

    # ---------------- Quarantine Vault ----------------
    def _refresh_quarantine_view(self):
        items = QuarantineManager.get_all_quarantined()
        self.card_quar_val.configure(text=str(len(items)))

        lines = []
        lines.append(f"{'ID':<18} {'FILENAME':<24} {'THREAT CLASSIFICATION':<28} {'TIMESTAMP'}")
        lines.append("=" * 85)
        if not items:
            lines.append("Vault is empty. No threats isolated.")
        else:
            for item in items:
                lines.append(f"{item.get('id', ''):<18} {item.get('filename', '')[:22]:<24} {item.get('threat_name', '')[:26]:<28} {item.get('timestamp', '')}")

        self.quarantine_textbox.configure(state="normal")
        self.quarantine_textbox.delete("0.0", "end")
        self.quarantine_textbox.insert("0.0", "\n".join(lines))
        self.quarantine_textbox.configure(state="disabled")

    # ---------------- Telemetry Update ----------------
    def _periodic_telemetry_update(self):
        try:
            telemetry = SystemController.get_system_telemetry()
            self.card_procs_val.configure(text=str(telemetry["total_processes"]))
            self.telemetry_label.configure(
                text=f"CPU: {telemetry['cpu_percent']}% | RAM: {telemetry['ram_percent']}% | Disk C: {telemetry['disk_usage']}% | Monitored: {telemetry['total_processes']}"
            )
        except Exception:
            pass
        self.after(2000, self._periodic_telemetry_update)

    def on_closing(self):
        self.toggle_all_shields(enable=False)
        self.destroy()

if __name__ == "__main__":
    app = MainWindow()
    app.protocol("WM_DELETE_WINDOW", app.on_closing)
    app.mainloop()
