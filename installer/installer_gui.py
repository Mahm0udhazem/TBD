import os
import sys
import shutil
import time
import json
import winreg
import subprocess
import threading
from pathlib import Path
from tkinter import filedialog, messagebox
import customtkinter as ctk
from PIL import Image

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

INSTALLER_TEXTS = {
    "ar": {
        "title": "معالج تثبيت برنامج TBD",
        "welcome_header": "مرحباً بك في معالج تثبيت TBD",
        "welcome_desc": (
            "سيقوم هذا المعالج بتثبيت TBD على جهازك.\n\n"
            "TBD هو نظام حماية استباقي متقدم يوفر درعاً ذكياً ضد فيروسات الفدية، "
            "هجمات الـ Zero-Day، ومحاولات استغلال النظام واختراقه محلياً بالكامل.\n\n"
            "يرجى النقر فوق 'التالي' للمتابعة وتحديد مكان التثبيت."
        ),
        "lang_select": "لغة المعالج والتثبيت:",
        "dest_header": "تحديد مسار التثبيت",
        "dest_desc": "اختر المجلد الذي ترغب في تثبيت TBD بداخله:",
        "dest_browse": "تصفح...",
        "space_required": "المساحة المطلوبة: حوالي 50 ميجابايت",
        "options_header": "خيارات وإعدادات إضافية",
        "opt_desktop": "إنشاء اختصار لبرنامج TBD على سطح المكتب",
        "opt_startmenu": "إضافة البرنامج إلى قائمة ابدأ (Start Menu)",
        "opt_autostart": "تشغيل TBD تلقائياً مع بدء تشغيل الويندوز (لحماية فورية مستمرة)",
        "opt_default_lang": "لغة البرنامج بعد التثبيت:",
        "installing_header": "جاري التثبيت...",
        "installing_desc": "يرجى الانتظار بينما يقوم المعالج بتثبيت ملفات TBD وإعداد الحماية على جهازك...",
        "finish_header": "اكتمل تثبيت TBD بنجاح!",
        "finish_desc": (
            "تم تثبيت TBD وإعداد دروع الحماية بنجاح على نظامك.\n"
            "أصبح جهازك الآن جاهزاً للتصدي لهجمات الفدية والتهديدات الاستباقية."
        ),
        "launch_now": "تشغيل TBD الآن",
        "btn_next": "التالي >",
        "btn_back": "< السابق",
        "btn_install": "تثبيت الآن",
        "btn_finish": "إنهاء",
        "btn_cancel": "إلغاء",
        "err_dir": "يرجى تحديد مسار تثبيت صحيح.",
        "success_title": "اكتمل التثبيت"
    },
    "en": {
        "title": "TBD Setup Wizard",
        "welcome_header": "Welcome to TBD Setup",
        "welcome_desc": (
            "This wizard will guide you through installing TBD on your computer.\n\n"
            "TBD is an autonomous active defense system providing real-time prevention "
            "against zero-day exploits, ransomware encryption cascades, and unauthorized LOLBin abuse.\n\n"
            "Click 'Next' to continue and select the destination folder."
        ),
        "lang_select": "Installation Language:",
        "dest_header": "Select Destination Location",
        "dest_desc": "Where should TBD be installed on your computer?",
        "dest_browse": "Browse...",
        "space_required": "Space required: approx. 50 MB",
        "options_header": "Additional Installation Options",
        "opt_desktop": "Create a Desktop shortcut",
        "opt_startmenu": "Add shortcut to Start Menu",
        "opt_autostart": "Launch TBD automatically when Windows boots",
        "opt_default_lang": "Default program language:",
        "installing_header": "Installing TBD...",
        "installing_desc": "Please wait while Setup installs TBD files and configures active defense...",
        "finish_header": "TBD Installation Completed",
        "finish_desc": (
            "TBD has been successfully installed on your computer.\n"
            "Your machine is now ready with autonomous zero-day protection."
        ),
        "launch_now": "Launch TBD immediately",
        "btn_next": "Next >",
        "btn_back": "< Back",
        "btn_install": "Install Now",
        "btn_finish": "Finish",
        "btn_cancel": "Cancel",
        "err_dir": "Please specify a valid destination folder.",
        "success_title": "Installation Finished"
    }
}

class TBDInstaller(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.current_lang = "en"
        self.step = 0
        
        # Determine root project directory and target binary
        if getattr(sys, 'frozen', False):
            meipass_dir = Path(getattr(sys, '_MEIPASS', ''))
            bundled_exe = meipass_dir / "TBD.exe"
            adjacent_exe = Path(sys.executable).parent / "TBD.exe"
            if bundled_exe.exists():
                self.source_exe = bundled_exe
            elif adjacent_exe.exists():
                self.source_exe = adjacent_exe
            else:
                self.source_exe = bundled_exe
            self.source_dir = Path(sys.executable).parent
        else:
            self.source_dir = Path(__file__).resolve().parent.parent
            self.source_exe = self.source_dir / "TBD.exe"

        # Determine assets directory
        if getattr(sys, 'frozen', False):
            base_dir = Path(getattr(sys, '_MEIPASS', Path(sys.executable).parent))
        else:
            base_dir = self.source_dir
        self.assets_dir = base_dir / "assets"
        self.ico_file = self.assets_dir / "icon.ico"
        self.logo_file = self.assets_dir / "logo.png"

        # Suggested default install directory
        local_appdata = os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))
        self.default_install_dir = str(Path(local_appdata) / "Programs" / "TBD")

        # Window Config
        self.title("TBD Setup")
        self.geometry("680x480")
        self.resizable(False, False)

        # Set Window Icon
        if self.ico_file.exists():
            try:
                self.iconbitmap(str(self.ico_file))
            except Exception:
                pass

        self._build_ui()
        self.show_step(0)

    def t(self, key: str) -> str:
        return INSTALLER_TEXTS[self.current_lang].get(key, key)

    def _build_ui(self):
        # Header Banner
        self.banner = ctk.CTkFrame(self, fg_color="#141720", height=80, corner_radius=0)
        self.banner.pack(fill="x", side="top")

        # Logo on right
        if self.logo_file.exists():
            try:
                logo_pil = Image.open(self.logo_file)
                self.logo_ctk = ctk.CTkImage(light_image=logo_pil, dark_image=logo_pil, size=(52, 52))
                self.logo_lbl = ctk.CTkLabel(self.banner, image=self.logo_ctk, text="")
                self.logo_lbl.pack(side="right", padx=20, pady=12)
            except Exception:
                pass

        banner_text_box = ctk.CTkFrame(self.banner, fg_color="transparent")
        banner_text_box.pack(side="left", padx=24, pady=12)

        self.banner_title = ctk.CTkLabel(
            banner_text_box,
            text="",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color="#4dabf7"
        )
        self.banner_title.pack(anchor="w")

        self.banner_sub = ctk.CTkLabel(
            banner_text_box,
            text="Autonomous Threat Defense & Sentinel Engine",
            font=ctk.CTkFont(size=11),
            text_color="#868e96"
        )
        self.banner_sub.pack(anchor="w")

        # Main Content Frame
        self.content_frame = ctk.CTkFrame(self, fg_color="#181b24", corner_radius=0)
        self.content_frame.pack(fill="both", expand=True)

        # Bottom Buttons Bar
        self.btn_bar = ctk.CTkFrame(self, fg_color="#141720", height=60, corner_radius=0)
        self.btn_bar.pack(fill="x", side="bottom")

        self.btn_cancel = ctk.CTkButton(
            self.btn_bar,
            text="",
            fg_color="#343a40",
            hover_color="#212529",
            width=90,
            command=self.destroy
        )
        self.btn_cancel.pack(side="left", padx=16, pady=14)

        self.btn_next = ctk.CTkButton(
            self.btn_bar,
            text="",
            fg_color="#1971c2",
            hover_color="#14548d",
            width=110,
            font=ctk.CTkFont(weight="bold"),
            command=self._on_next_click
        )
        self.btn_next.pack(side="right", padx=(6, 16), pady=14)

        self.btn_back = ctk.CTkButton(
            self.btn_bar,
            text="",
            fg_color="#495057",
            hover_color="#343a40",
            width=90,
            command=self._on_back_click
        )
        self.btn_back.pack(side="right", padx=6, pady=14)

    def _clear_content(self):
        for w in self.content_frame.winfo_children():
            w.destroy()

    def show_step(self, step_idx: int):
        self.step = step_idx
        self._clear_content()

        # Update base texts
        self.title(self.t("title"))
        self.btn_cancel.configure(text=self.t("btn_cancel"))
        self.btn_back.configure(text=self.t("btn_back"))
        self.btn_next.configure(text=self.t("btn_next"))

        if step_idx == 0:
            self._render_step_welcome()
        elif step_idx == 1:
            self._render_step_destination()
        elif step_idx == 2:
            self._render_step_options()
        elif step_idx == 3:
            self._render_step_installing()
        elif step_idx == 4:
            self._render_step_finish()

    # --- Step 0: Welcome & Language ---
    def _render_step_welcome(self):
        self.banner_title.configure(text=self.t("welcome_header"))
        self.btn_back.configure(state="disabled")

        lbl_desc = ctk.CTkLabel(
            self.content_frame,
            text=self.t("welcome_desc"),
            font=ctk.CTkFont(size=13),
            wraplength=600,
            justify="right" if self.current_lang == "ar" else "left"
        )
        lbl_desc.pack(anchor="w", padx=30, pady=(25, 20))

        lang_box = ctk.CTkFrame(self.content_frame, fg_color="transparent")
        lang_box.pack(anchor="w", padx=30, pady=10)

        lbl_lang = ctk.CTkLabel(lang_box, text=self.t("lang_select"), font=ctk.CTkFont(weight="bold"))
        lbl_lang.pack(side="left", padx=(0, 12))

        self.menu_lang = ctk.CTkOptionMenu(
            lang_box,
            values=["English", "العربية (Arabic)"],
            command=self._on_lang_switch,
            width=160
        )
        self.menu_lang.set("English" if self.current_lang == "en" else "العربية (Arabic)")
        self.menu_lang.pack(side="left")

    def _on_lang_switch(self, choice: str):
        self.current_lang = "en" if "Arabic" in choice or "العربية" in choice else "en"
        self.show_step(0)

    # --- Step 1: Destination Folder ---
    def _render_step_destination(self):
        self.banner_title.configure(text=self.t("dest_header"))
        self.btn_back.configure(state="normal")
        self.btn_next.configure(text=self.t("btn_next"))

        lbl_desc = ctk.CTkLabel(
            self.content_frame,
            text=self.t("dest_desc"),
            font=ctk.CTkFont(size=13)
        )
        lbl_desc.pack(anchor="w", padx=30, pady=(20, 10))

        pick_frame = ctk.CTkFrame(self.content_frame, fg_color="transparent")
        pick_frame.pack(fill="x", padx=30, pady=6)

        self.dest_entry = ctk.CTkEntry(
            pick_frame,
            font=ctk.CTkFont(size=12),
            height=36
        )
        self.dest_entry.insert(0, getattr(self, "selected_dir", self.default_install_dir))
        self.dest_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))

        btn_browse = ctk.CTkButton(
            pick_frame,
            text=self.t("dest_browse"),
            width=100,
            height=36,
            command=self._browse_destination
        )
        btn_browse.pack(side="right")

        lbl_space = ctk.CTkLabel(
            self.content_frame,
            text=self.t("space_required"),
            font=ctk.CTkFont(size=11),
            text_color="#868e96"
        )
        lbl_space.pack(anchor="w", padx=30, pady=(15, 0))

    def _browse_destination(self):
        folder = filedialog.askdirectory(title="Select Destination Folder", initialdir=self.dest_entry.get())
        if folder:
            self.dest_entry.delete(0, "end")
            self.dest_entry.insert(0, folder)

    # --- Step 2: Options ---
    def _render_step_options(self):
        self.banner_title.configure(text=self.t("options_header"))
        self.btn_back.configure(state="normal")
        self.btn_next.configure(text=self.t("btn_install"))

        opts_box = ctk.CTkFrame(self.content_frame, fg_color="transparent")
        opts_box.pack(anchor="w", padx=30, pady=25)

        self.cb_desktop = ctk.CTkCheckBox(opts_box, text=self.t("opt_desktop"), font=ctk.CTkFont(size=13))
        self.cb_desktop.select()
        self.cb_desktop.pack(anchor="w", pady=8)

        self.cb_startmenu = ctk.CTkCheckBox(opts_box, text=self.t("opt_startmenu"), font=ctk.CTkFont(size=13))
        self.cb_startmenu.select()
        self.cb_startmenu.pack(anchor="w", pady=8)

        self.cb_autostart = ctk.CTkCheckBox(opts_box, text=self.t("opt_autostart"), font=ctk.CTkFont(size=13))
        self.cb_autostart.select()
        self.cb_autostart.pack(anchor="w", pady=8)

    # --- Step 3: Installing Progress ---
    def _render_step_installing(self):
        self.banner_title.configure(text=self.t("installing_header"))
        self.btn_back.configure(state="disabled")
        self.btn_next.configure(state="disabled")
        self.btn_cancel.configure(state="disabled")

        lbl_desc = ctk.CTkLabel(self.content_frame, text=self.t("installing_desc"), font=ctk.CTkFont(size=13))
        lbl_desc.pack(anchor="w", padx=30, pady=(35, 15))

        self.progress_bar = ctk.CTkProgressBar(self.content_frame, width=600, height=18)
        self.progress_bar.pack(anchor="center", pady=10)
        self.progress_bar.set(0.0)

        self.lbl_status = ctk.CTkLabel(self.content_frame, text="Preparing installation...", font=ctk.CTkFont(size=11), text_color="#adb5bd")
        self.lbl_status.pack(anchor="w", padx=35, pady=6)

        # Launch worker thread
        threading.Thread(target=self._execute_installation_worker, daemon=True).start()

    def _execute_installation_worker(self):
        dest = Path(self.selected_dir)
        try:
            self._update_progress(0.15, "Creating target directory structure...")
            dest.mkdir(parents=True, exist_ok=True)
            time.sleep(0.4)

            # Copy TBD.exe or package contents
            self._update_progress(0.40, "Copying TBD executable and core defense modules...")
            if self.source_exe.exists():
                shutil.copy2(self.source_exe, dest / "TBD.exe")
            else:
                # If running from source, copy TBD.py and core folders
                for item in ["TBD.py", "core", "ui"]:
                    src = self.source_dir / item
                    dst = dest / item
                    if src.is_dir():
                        shutil.copytree(src, dst, dirs_exist_ok=True)
                    elif src.is_file():
                        shutil.copy2(src, dst)
            time.sleep(0.5)

            # Copy assets (icons and logos)
            if self.assets_dir.exists():
                shutil.copytree(self.assets_dir, dest / "assets", dirs_exist_ok=True)

            # Write Initial Config
            self._update_progress(0.65, "Configuring defense preferences and registry keys...")
            config_dir = Path(os.environ.get("APPDATA", Path.home())) / "TBD"
            config_dir.mkdir(parents=True, exist_ok=True)
            initial_cfg = {
                "language": self.current_lang,
                "theme": "Dark",
                "auto_start": bool(self.opt_autostart_val),
                "auto_kill": True,
                "sensitivity": "Normal",
                "canary_locations": {"desktop": True, "documents": True, "downloads": True, "pictures": True}
            }
            with open(config_dir / "settings.json", "w", encoding="utf-8") as f:
                json.dump(initial_cfg, f, indent=4, ensure_ascii=False)

            # Create Shortcuts
            target_binary = dest / "TBD.exe"
            self._update_progress(0.85, "Creating desktop shortcuts...")
            if self.opt_desktop_val:
                desktop = Path.home() / "Desktop"
                self._create_windows_shortcut(str(target_binary), str(desktop / "TBD.lnk"), "TBD Active Defense")

            if self.opt_startmenu_val:
                start_menu = Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs"
                self._create_windows_shortcut(str(target_binary), str(start_menu / "TBD.lnk"), "TBD Active Defense")

            # Configure Auto-Start
            if self.opt_autostart_val:
                self._set_registry_autostart(str(target_binary))

            self._update_progress(1.0, "Installation complete.")
            time.sleep(0.5)
            self.after(0, lambda: self.show_step(4))

        except Exception as e:
            self.after(0, lambda: messagebox.showerror("Setup Error", f"Installation failed: {str(e)}"))

    def _update_progress(self, val: float, msg: str):
        self.after(0, lambda: (self.progress_bar.set(val), self.lbl_status.configure(text=msg)))

    def _create_windows_shortcut(self, target_path: str, shortcut_path: str, description: str):
        try:
            work_dir = str(Path(target_path).parent)
            ps_cmd = (
                f"$s=(New-Object -COM WScript.Shell).CreateShortcut('{shortcut_path}');"
                f"$s.TargetPath='{target_path}';"
                f"$s.WorkingDirectory='{work_dir}';"
                f"$s.Description='{description}';"
                f"$s.Save()"
            )
            subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd],
                           capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
        except Exception:
            pass

    def _set_registry_autostart(self, target_exe: str):
        try:
            key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, "TBD", 0, winreg.REG_SZ, f'"{target_exe}"')
        except Exception:
            pass

    # --- Step 4: Finished ---
    def _render_step_finish(self):
        self.banner_title.configure(text=self.t("finish_header"))
        self.btn_back.configure(state="disabled")
        self.btn_cancel.configure(state="disabled")
        self.btn_next.configure(state="normal", text=self.t("btn_finish"))

        lbl_desc = ctk.CTkLabel(
            self.content_frame,
            text=self.t("finish_desc"),
            font=ctk.CTkFont(size=13),
            wraplength=600,
            justify="right" if self.current_lang == "ar" else "left"
        )
        lbl_desc.pack(anchor="w", padx=30, pady=(30, 20))

        self.cb_launch = ctk.CTkCheckBox(self.content_frame, text=self.t("launch_now"), font=ctk.CTkFont(size=13, weight="bold"))
        self.cb_launch.select()
        self.cb_launch.pack(anchor="w", padx=30, pady=10)

    def _on_next_click(self):
        if self.step == 0:
            self.show_step(1)
        elif self.step == 1:
            dest = self.dest_entry.get().strip()
            if not dest:
                messagebox.showerror("Error", self.t("err_dir"))
                return
            self.selected_dir = dest
            self.show_step(2)
        elif self.step == 2:
            self.opt_desktop_val = bool(self.cb_desktop.get())
            self.opt_startmenu_val = bool(self.cb_startmenu.get())
            self.opt_autostart_val = bool(self.cb_autostart.get())
            self.show_step(3)
        elif self.step == 4:
            # Finish action
            if self.cb_launch.get():
                target_exe = Path(self.selected_dir) / "TBD.exe"
                if target_exe.exists():
                    subprocess.Popen([str(target_exe)], creationflags=subprocess.DETACHED_PROCESS if os.name == 'nt' else 0)
            self.destroy()

    def _on_back_click(self):
        if self.step > 0:
            self.show_step(self.step - 1)

if __name__ == "__main__":
    app = TBDInstaller()
    app.mainloop()
