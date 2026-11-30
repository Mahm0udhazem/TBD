"""
TBD Internationalization (i18n) Engine
Provides native, expressive, non-literal Arabic and English localization.
"""

STRINGS = {
    "en": {
        "app_title": "TBD",
        "app_subtitle": "Autonomous Zero-Day & Ransomware Endpoint Defense",
        "admin_active": "● Administrator Privileges Active (Maximum Defense)",
        "admin_limited": "● User Mode (Run as Admin for network isolation)",
        "status_secure": "PROTECTION: ACTIVE & SYSTEM SECURE",
        "status_threat": "ALERT: THREAT DETECTED & NEUTRALIZED",
        "status_isolated": "EMERGENCY: SYSTEM ISOLATED (AIR-GAPPED)",
        
        # Tabs
        "tab_dashboard": "Security Dashboard",
        "tab_scanner": "File Scanner",
        "tab_processes": "Active Processes",
        "tab_logs": "Event Logs",
        "tab_quarantine": "Quarantine Vault",
        "tab_settings": "Settings",
        
        # Dashboard KPIs
        "kpi_threats": "THREATS BLOCKED",
        "kpi_canaries": "CANARY DECOYS",
        "kpi_canaries_val": "4 Folders Protected",
        "kpi_processes": "PROCESSES MONITORERED",
        "kpi_quarantine": "QUARANTINED FILES",
        
        # Shields
        "shields_title": "REAL-TIME ACTIVE DEFENSE SHIELDS",
        "sh_behavioral_title": "Behavioral Anomaly & LOLBins Defense",
        "sh_behavioral_desc": "Monitors running programs to block zero-day exploits, memory injections, and hidden malicious scripts.",
        "sh_ransomware_title": "Zero-Day Ransomware Decoy Traps",
        "sh_ransomware_desc": "Plants smart decoy files in key folders to catch and terminate ransomware instantly before user files can be touched.",
        "sh_network_title": "Outbound Network & Reverse Shell Watchdog",
        "sh_network_desc": "Prevents unauthorized outbound connections, data theft, and remote hacker command & control (C2) channels.",
        "sh_persistence_title": "Startup & Registry Auto-Run Guard",
        "sh_persistence_desc": "Guards Windows startup and registry against stealthy trojans attempting to launch automatically on reboot.",
        
        # Actions
        "actions_title": "AUTONOMOUS AIR-GAP & RESCUE CONTROLS",
        "btn_isolate": "[ALERT] Emergency Air-Gap (Isolate Host)",
        "btn_restore": "Restore Network Connectivity",
        "btn_refresh_canaries": "Refresh Decoy Canaries",
        
        # Scanner Tab
        "scan_placeholder": "Select a file to inspect for zero-day threats, packed code, and ransomware signatures...",
        "btn_browse": "Browse File",
        "btn_scan": "Deep Scan",
        "scan_ready": "READY TO SCAN",
        "btn_quarantine_scan": "Quarantine Threat Immediately",
        
        # Process Tab
        "proc_title": "RUNNING PROCESSES & BEHAVIORAL RISK RATINGS",
        "btn_refresh_proc": "Refresh Process List",
        
        # Logs Tab
        "logs_title": "REAL-TIME SECURITY AUDIT LOGS",
        "btn_clear_logs": "Clear Logs",
        
        # Quarantine Tab
        "quarantine_title": "NEUTRALIZED THREATS (XOR ENCRYPTED VAULT)",
        "btn_refresh_vault": "Refresh Vault",
        
        # Settings Tab
        "settings_title": "TBD PREFERENCES & SYSTEM CONFIGURATION",
        "settings_section_general": "General & Startup",
        "settings_autostart": "Launch TBD automatically when Windows boots",
        "settings_autostart_desc": "Keep the system protected from the very moment the computer turns on.",
        "settings_language": "Display Language",
        "settings_theme": "Visual Theme",
        "theme_dark": "Dark Theme (Cybersecurity)",
        "theme_light": "Light Theme",
        "theme_system": "System Default",
        
        "settings_section_defense": "Autonomous Defense Behavior",
        "settings_autokill": "Automatically terminate and quarantine detected threats",
        "settings_autokill_desc": "When enabled, malicious processes and zero-day encryptors are halted immediately without delay.",
        "settings_sensitivity": "Heuristic Scanning Sensitivity",
        "sens_normal": "Normal - Recommended for standard everyday use",
        "sens_high": "High - Strict inspection of unknown or untrusted scripts",
        "sens_strict": "Strict - Maximum scrutiny (ideal for high-risk environments)",
        
        "settings_section_canary": "Ransomware Decoy Trap Locations",
        "canary_desktop": "Protect Desktop folder",
        "canary_documents": "Protect Documents folder",
        "canary_downloads": "Protect Downloads folder",
        "canary_pictures": "Protect Pictures folder",
        
        "btn_save_settings": "Save Settings",
        "btn_reset_settings": "↺ Reset to Defaults",
        "settings_saved_msg": "Settings have been successfully updated and saved.",
        "settings_reset_msg": "Settings have been reset to factory defaults.",
        
        # Dialogs
        "confirm_isolation_title": "Confirm Host Isolation",
        "confirm_isolation_msg": "Are you sure you want to cut off all network connectivity?\n\nThis will disable network adapters to contain an active infection.",
        "isolation_success": "System network adapters successfully disabled and IP released.",
        "restore_success": "Network adapters re-enabled and IP address renewed successfully.",

    },
    
    "ar": {
        "app_title": "TBD",
        "app_subtitle": "منظومة الدفاع الاستباقي والحماية من فيروسات الفدية وهجمات الـ Zero-Day",
        "admin_active": "● صلاحيات الأدمن مفعلة (حماية قصوى وصلاحيات عزل كاملة)",
        "admin_limited": "● وضع مستخدم عادي (شغل البرنامج كمسؤول للحصول على صلاحيات عزل الشبكة)",
        "status_secure": "حالة الحماية: الجهاز آمن ومحمي بالكامل",
        "status_threat": "تنبيه: تم رصد تهديد خطير وإيقافه بنجاح",
        "status_isolated": "حالة الطوارئ: تم عزل الجهاز وفصل الإنترنت لمنع انتشار الهجوم",
        
        # Tabs
        "tab_dashboard": "لوحة الحماية والتحكم",
        "tab_scanner": "فحص الملفات المتقدم",
        "tab_processes": "البرامج والعمليات النشطة",
        "tab_logs": "سجل الأحداث والتنبيهات",
        "tab_quarantine": "قبو العزل للملفات المشبوهة",
        "tab_settings": "إعدادات البرنامج",
        
        # Dashboard KPIs
        "kpi_threats": "التهديدات التي تم تحييدها",
        "kpi_canaries": "مصائد الطعوم النشطة",
        "kpi_canaries_val": "4 مجلدات مراقبة",
        "kpi_processes": "العمليات الخاضعة للمراقبة",
        "kpi_quarantine": "الملفات المعزولة",
        
        # Shields
        "shields_title": "دروع الحماية الاستباقية النشطة",
        "sh_behavioral_title": "درع مراقبة سلوك البرامج المشبوهة (Behavioral Shield)",
        "sh_behavioral_desc": "يراقب البرامج الشغالة ويكتشف محاولات الاختراق وحقن الذاكرة واستغلال أوامر الويندوز الخفية حتى لو كان الفيروس جديداً تماماً.",
        "sh_ransomware_title": "مصائد برمجيات الفدية الذكية (Ransomware Decoy Traps)",
        "sh_ransomware_desc": "يزرع ملفات تمويه في مجلداتك الحيوية؛ وعندما يحاول فيروس فدية لمسها، يتم رصده وقتل برنامجه فوراً قبل أن يصل لملفاتك الحقيقية.",
        "sh_network_title": "حارس الاتصالات ومحاولات سحب البيانات (Network Sentinel)",
        "sh_network_desc": "يمنع محاولات التجسس وسحب البيانات، ويغلق فوراً أي اتصال خارجي مشبوه يفتحه مخترق أو فيروس.",
        "sh_persistence_title": "حامي بدء التشغيل التلقائي (Startup & Registry Guard)",
        "sh_persistence_desc": "يمنع الفيروسات وأحصنة طروادة من تثبيت نفسها لتعمل في الخفاء كلما قمت بفتح الكمبيوتر.",
        
        # Actions
        "actions_title": "أدوات التدخل السريع وعزل الجهاز",
        "btn_isolate": "[ALERT] عزل الجهاز فوراً (قطع الإنترنت لمنع انتشار الفيروس)",
        "btn_restore": "استعادة اتصال الشبكة والإنترنت",
        "btn_refresh_canaries": "إعادة تهيئة ملفات الطُعم الذكية",
        
        # Scanner Tab
        "scan_placeholder": "اختر ملفاً لفحصه واكتشاف ما إذا كان يحتوي على تشفير خبيث أو أكواد غير آمنة...",
        "btn_browse": "اختيار ملف",
        "btn_scan": "بدء الفحص العميق",
        "scan_ready": "جاهز للفحص",
        "btn_quarantine_scan": "نقل الملف المشبوه إلى قبو العزل فوراً",
        
        # Process Tab
        "proc_title": "البرامج الشغالة حالياً ودرجة خطورتها التقديرية",
        "btn_refresh_proc": "تحديث قائمة البرامج",
        
        # Logs Tab
        "logs_title": "سجل الأحداث الأمنية والعمليات المنفذة",
        "btn_clear_logs": "مسح السجل",
        
        # Quarantine Tab
        "quarantine_title": "الملفات المعزولة والمنزوعة الخطورة (مشفرة داخل القبو الآمن)",
        "btn_refresh_vault": "تحديث القبو",
        
        # Settings Tab
        "settings_title": "إعدادات وتفضيلات برنامج TBD",
        "settings_section_general": "عام وبدء التشغيل",
        "settings_autostart": "تشغيل TBD تلقائياً مع بدء إقلاع الويندوز",
        "settings_autostart_desc": "يحافظ على أمان جهازك وحمايته منذ اللحظة الأولى لفتح الكمبيوتر.",
        "settings_language": "لغة البرنامج (Language)",
        "settings_theme": "المظهر والألوان",
        "theme_dark": "المظهر الداكن (Cybersecurity Dark)",
        "theme_light": "المظهر الفاتح (Light)",
        "theme_system": "حسب إعدادات الويندوز (System)",
        
        "settings_section_defense": "سلوك التعامل مع التهديدات",
        "settings_autokill": "إيقاف البرامج الخبيثة وعزلها تلقائياً وبسرعة فائقة",
        "settings_autokill_desc": "عند تفعيل هذا الخيار، يتم قتل العمليات المشبوهة وتطويق فيروسات الفدية فور رصدها دون انتظار.",
        "settings_sensitivity": "مستوى حساسية الفحص الاستباقي",
        "sens_normal": "عادي (Normal) - متوازن ومناسب للاستخدام اليومي بدون إزعاج",
        "sens_high": "مرتفع (High) - تدقيق مشدد على البرامج والسكريبتات غير الموثوقة",
        "sens_strict": "صارم (Strict) - حماية قصوى وتدقيق فائق (مناسب عند الشك في وجود هجوم)",
        
        "settings_section_canary": "أماكن نشر مصائد فيروسات الفدية (Decoys)",
        "canary_desktop": "حماية مجلد سطح المكتب (Desktop)",
        "canary_documents": "حماية مجلد المستندات (Documents)",
        "canary_downloads": "حماية مجلد التنزيلات (Downloads)",
        "canary_pictures": "حماية مجلد الصور (Pictures)",
        
        "btn_save_settings": "حفظ الإعدادات",
        "btn_reset_settings": "↺ استعادة الإعدادات الافتراضية",
        "settings_saved_msg": "تم حفظ الإعدادات بنجاح وتحديث النظام.",
        "settings_reset_msg": "تمت استعادة الإعدادات الأصلية الافتراضية.",
        
        # Dialogs
        "confirm_isolation_title": "تأكيد عزل الجهاز",
        "confirm_isolation_msg": "هل أنت متأكد من رغبتك في عزل الجهاز عن الشبكة بالكامل؟\n\nسيتم تعطيل كروت الشبكة والإنترنت لحصار أي هجوم ومنع تسريب بياناتك.",
        "isolation_success": "تم فصل كروت الشبكة بنجاح وعزل الجهاز عن أي خطر خارجي.",
        "restore_success": "تمت إعادة تشغيل الشبكة والإنترنت بنجاح.",

    }
}

class I18n:
    """Localization helper class."""
    _current_lang = "en"

    @classmethod
    def set_language(cls, lang: str):
        if lang in STRINGS:
            cls._current_lang = lang

    @classmethod
    def get_language(cls) -> str:
        return cls._current_lang

    @classmethod
    def is_rtl(cls) -> bool:
        """Returns True if current language is right-to-left."""
        return cls._current_lang == "ar"

    @classmethod
    def t(cls, key: str, default: str = "") -> str:
        """Translates a key according to the current language."""
        lang_dict = STRINGS.get(cls._current_lang, STRINGS["en"])
        if key in lang_dict:
            return lang_dict[key]
        # Fallback to English
        return STRINGS["en"].get(key, default or key)
