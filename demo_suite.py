"""
TBD - Interactive ISEF Live Demonstration & Threat Simulator
Author: Mahmoud Hazem
Designed for live presentations in front of ISEF judges.

This tool safely simulates realistic zero-day attacks, ransomware encryption,
LOLBin abuse, and backdoor persistence to trigger and showcase TBD's real-time defense actions.

Supports English (default) and Arabic (RTL) with a live language toggle button.
"""

import os
import sys
import time
import socket
import winreg
import subprocess
import threading
from pathlib import Path
from tkinter import messagebox
import customtkinter as ctk

# Ensure project root is in path
ROOT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT_DIR))

from core.ransomware_shield import RansomwareShield
from core.heuristic_scanner import HeuristicScanner
from core.i18n import I18n

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("dark-blue")


class ISEFDemoSuite(ctk.CTk):
    def __init__(self):
        super().__init__()

        # Default to English
        I18n.set_language("en")

        self.title("TBD - ISEF Live Attack & Demonstration Console")
        self.geometry("820x660")
        self.resizable(False, False)

        # Set window icon if exists
        ico_path = ROOT_DIR / "assets" / "icon.ico"
        if ico_path.exists():
            try:
                self.iconbitmap(str(ico_path))
            except Exception:
                pass

        # Store widget references for localization refresh
        self._demo_cards = []
        self._build_ui()

    def _build_ui(self):
        # Header Banner
        self.header = ctk.CTkFrame(self, fg_color="#1a0c0e", height=90, corner_radius=10)
        self.header.pack(fill="x", padx=16, pady=12)

        # Language toggle button (top-right corner of header)
        self.lang_btn = ctk.CTkButton(
            self.header,
            text="العربية",
            width=90,
            height=32,
            fg_color="#1971c2",
            hover_color="#14548d",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            command=self._toggle_language
        )
        self.lang_btn.pack(side="right", padx=16, pady=12, anchor="ne")

        # Title text box
        title_box = ctk.CTkFrame(self.header, fg_color="transparent")
        title_box.pack(side="left", fill="x", expand=True, padx=20, pady=12)

        self.header_title = ctk.CTkLabel(
            title_box,
            text="",
            font=ctk.CTkFont(family="Segoe UI", size=18, weight="bold"),
            text_color="#ff6b6b"
        )
        self.header_title.pack(anchor="w")

        self.header_sub = ctk.CTkLabel(
            title_box,
            text="",
            font=ctk.CTkFont(family="Segoe UI", size=12),
            text_color="#ced4da"
        )
        self.header_sub.pack(anchor="w")

        # Scrollable Action Cards Container
        self.scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        self.scroll.pack(fill="both", expand=True, padx=16, pady=6)

        # Create demo cards
        demos = [
            ("1", "demo1_title", "demo1_desc", "demo1_btn", "#c92a2a", self._demo_ransomware_attack),
            ("2", "demo2_title", "demo2_desc", "demo2_btn", "#e03131", self._demo_lolbin_attack),
            ("3", "demo3_title", "demo3_desc", "demo3_btn", "#d6336c", self._demo_network_shell),
            ("4", "demo4_title", "demo4_desc", "demo4_btn", "#ae3ec9", self._demo_persistence),
            ("5", "demo5_title", "demo5_desc", "demo5_btn", "#1971c2", self._demo_generate_sample),
        ]

        for num, title_key, desc_key, btn_key, color, cmd in demos:
            card_widgets = self._create_demo_card(self.scroll, num, title_key, desc_key, btn_key, color, cmd)
            self._demo_cards.append(card_widgets)

        # Status Bar at bottom
        self.status_box = ctk.CTkFrame(self, fg_color="#141720", height=65, corner_radius=10)
        self.status_box.pack(fill="x", padx=16, pady=(6, 12))

        self.status_lbl = ctk.CTkLabel(
            self.status_box,
            text="",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            text_color="#51cf66"
        )
        self.status_lbl.pack(side="left", padx=16, pady=12)

        self.btn_cleanup = ctk.CTkButton(
            self.status_box,
            text="",
            width=180,
            fg_color="#343a40",
            hover_color="#212529",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            command=self._cleanup_test_artifacts
        )
        self.btn_cleanup.pack(side="right", padx=16, pady=12)

        # Apply initial texts
        self._refresh_texts()

    def _create_demo_card(self, parent, number, title_key, desc_key, btn_key, btn_color, command):
        """Creates a demo card and returns references for localization refresh."""
        card = ctk.CTkFrame(parent, fg_color="#1c1f26", corner_radius=10)
        card.pack(fill="x", pady=6)

        # Title row
        t_box = ctk.CTkFrame(card, fg_color="transparent")
        t_box.pack(fill="x", padx=14, pady=(10, 4))

        badge = ctk.CTkLabel(
            t_box,
            text="",
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            text_color="#ff6b6b"
        )
        badge.pack(side="left", padx=(0, 8))

        t_lbl = ctk.CTkLabel(
            t_box,
            text="",
            font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            text_color="#dee2e6"
        )
        t_lbl.pack(side="left")

        # Description
        d_lbl = ctk.CTkLabel(
            card,
            text="",
            font=ctk.CTkFont(family="Segoe UI", size=11),
            text_color="#adb5bd",
            wraplength=740,
            justify="left"
        )
        d_lbl.pack(anchor="w", padx=14, pady=(0, 8))

        # Launch Button
        btn = ctk.CTkButton(
            card,
            text="",
            fg_color=btn_color,
            hover_color="#9b1c1c" if "2a" in btn_color else "#339af0",
            height=36,
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            command=command
        )
        btn.pack(anchor="e", padx=14, pady=(0, 10))

        return {
            "number": number,
            "title_key": title_key,
            "desc_key": desc_key,
            "btn_key": btn_key,
            "badge": badge,
            "title_lbl": t_lbl,
            "desc_lbl": d_lbl,
            "btn": btn,
            "t_box": t_box,
            "card": card,
        }

    def _toggle_language(self):
        """Toggles between English and Arabic."""
        if I18n.get_language() == "en":
            I18n.set_language("ar")
        else:
            I18n.set_language("en")
        self._refresh_texts()

    def _refresh_texts(self):
        """Updates all texts and layout direction based on current language."""
        is_rtl = I18n.is_rtl()
        justify = "right" if is_rtl else "left"
        anchor_start = "e" if is_rtl else "w"
        anchor_end = "w" if is_rtl else "e"

        # Header
        self.header_title.configure(
            text=I18n.t("demo_title"),
            anchor=anchor_start,
            justify=justify
        )
        self.header_sub.configure(
            text=I18n.t("demo_subtitle"),
            anchor=anchor_start,
            justify=justify
        )

        # Language button text shows the OTHER language
        self.lang_btn.configure(text="العربية" if not is_rtl else "English")

        # Status bar
        self.status_lbl.configure(
            text=I18n.t("demo_status_ready"),
            anchor=anchor_start,
            justify=justify
        )
        self.btn_cleanup.configure(text=I18n.t("demo_btn_cleanup"))

        # Demo cards
        for card in self._demo_cards:
            num = card["number"]
            card["badge"].configure(text=f"{I18n.t('demo_badge_prefix')}{num}")
            card["title_lbl"].configure(
                text=I18n.t(card["title_key"]),
                anchor=anchor_start,
                justify=justify
            )
            card["desc_lbl"].configure(
                text=I18n.t(card["desc_key"]),
                justify=justify,
                anchor=anchor_start
            )
            card["btn"].configure(text=I18n.t(card["btn_key"]))

            # Re-pack badge & title for RTL/LTR order
            card["badge"].pack_forget()
            card["title_lbl"].pack_forget()

            if is_rtl:
                card["title_lbl"].pack(side="right")
                card["badge"].pack(side="right", padx=(8, 0))
            else:
                card["badge"].pack(side="left", padx=(0, 8))
                card["title_lbl"].pack(side="left")

            # Re-pack button alignment
            card["btn"].pack_forget()
            card["btn"].pack(anchor=anchor_end, padx=14, pady=(0, 10))

    # --- Demo Actions ---

    def _demo_ransomware_attack(self):
        """Simulates ransomware encrypting a canary bait file."""
        self.status_lbl.configure(text=I18n.t("demo1_running"), text_color="#fab005")

        desktop_canary = Path.home() / "Desktop" / "!00_tbd_sentinel_decoy.docx"
        docs_canary = Path.home() / "Documents" / "!00_tbd_sentinel_decoy.docx"
        target = desktop_canary if desktop_canary.exists() else docs_canary

        if not target.exists():
            target.write_bytes(b"TBD_BEHAVIORAL_CANARY_ACTIVE_INTEGRITY_CHECK_SECURE_DOCUMENT_PAYLOAD_V2" * 50)
            time.sleep(0.5)

        try:
            high_entropy_bytes = os.urandom(1024)
            target.write_bytes(high_entropy_bytes)

            messagebox.showinfo(
                I18n.t("demo1_dialog_title"),
                I18n.t("demo1_dialog_msg").format(target.name)
            )
            self.status_lbl.configure(text=I18n.t("demo1_done"), text_color="#51cf66")
        except Exception as e:
            messagebox.showerror(I18n.t("demo_error"), I18n.t("demo_error_msg").format(str(e)))

    def _demo_lolbin_attack(self):
        """Simulates suspicious LOLBin obfuscation."""
        self.status_lbl.configure(text=I18n.t("demo2_running"), text_color="#fab005")

        encoded_cmd = "V3JpdGUtSG9zdCAnVEJEIFRlc3QgTG9sYmluJw=="  # Write-Host 'TBD Test Lolbin'
        cmd = ["powershell.exe", "-w", "hidden", "-enc", encoded_cmd]

        try:
            subprocess.Popen(cmd, creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
            messagebox.showinfo(
                I18n.t("demo2_dialog_title"),
                I18n.t("demo2_dialog_msg")
            )
            self.status_lbl.configure(text=I18n.t("demo2_done"), text_color="#51cf66")
        except Exception as e:
            messagebox.showerror(I18n.t("demo_error"), I18n.t("demo_error_msg").format(str(e)))

    def _demo_network_shell(self):
        """Attempts an outbound socket connection on known backdoor port 4444."""
        self.status_lbl.configure(text=I18n.t("demo3_running"), text_color="#fab005")

        def socket_worker():
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(1.5)
                s.connect_ex(("192.0.2.1", 4444))
                s.close()
            except Exception:
                pass

        threading.Thread(target=socket_worker, daemon=True).start()
        messagebox.showinfo(
            I18n.t("demo3_dialog_title"),
            I18n.t("demo3_dialog_msg")
        )
        self.status_lbl.configure(text=I18n.t("demo3_done"), text_color="#51cf66")

    def _demo_persistence(self):
        """Adds a harmless test auto-run key in registry."""
        self.status_lbl.configure(text=I18n.t("demo4_running"), text_color="#fab005")
        try:
            key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, "TBD_Judge_Demo_Persistence", 0, winreg.REG_SZ, r"C:\Temp\simulated_trojan.exe")

            messagebox.showinfo(
                I18n.t("demo4_dialog_title"),
                I18n.t("demo4_dialog_msg")
            )
            self.status_lbl.configure(text=I18n.t("demo4_done"), text_color="#51cf66")
        except Exception as e:
            messagebox.showerror(I18n.t("demo_error"), I18n.t("demo_error_msg").format(str(e)))

    def _demo_generate_sample(self):
        """Generates a mock packed high-entropy file on Desktop for scanning."""
        desktop = Path.home() / "Desktop"
        sample_path = desktop / "Suspicious_ZeroDay_Sample.bin"

        try:
            payload = bytearray(b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00")
            payload += os.urandom(2048)
            payload += b" ATTENTION! All your files have been encrypted using military grade AES-256! "
            payload += b" To decrypt your files pay bitcoin to address: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa "
            payload += b" -w hidden -encodedcommand downloadstring invoke-expression "

            sample_path.write_bytes(payload)
            messagebox.showinfo(
                I18n.t("demo5_dialog_title"),
                I18n.t("demo5_dialog_msg").format(sample_path.name)
            )
            self.status_lbl.configure(
                text=I18n.t("demo5_done").format(sample_path.name),
                text_color="#51cf66"
            )
        except Exception as e:
            messagebox.showerror(I18n.t("demo_error"), I18n.t("demo_error_msg").format(str(e)))

    def _cleanup_test_artifacts(self):
        """Cleans up all simulated test keys and files."""
        cleaned = []

        # 1. Clean registry test key
        try:
            key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, "TBD_Judge_Demo_Persistence")
                cleaned.append(I18n.t("demo_cleanup_regkey"))
        except Exception:
            pass

        # 2. Clean sample file on Desktop
        sample_path = Path.home() / "Desktop" / "Suspicious_ZeroDay_Sample.bin"
        if sample_path.exists():
            sample_path.unlink()
            cleaned.append(I18n.t("demo_cleanup_sample"))

        summary = I18n.t("demo_cleanup_msg").format(
            ", ".join(cleaned) if cleaned else I18n.t("demo_cleanup_none")
        )
        messagebox.showinfo(I18n.t("demo_cleanup_title"), summary)
        self.status_lbl.configure(text=summary, text_color="#51cf66")


if __name__ == "__main__":
    app = ISEFDemoSuite()
    app.mainloop()
