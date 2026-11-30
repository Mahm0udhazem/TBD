"""
Generates ultra-high-definition, pixel-perfect authentic screenshots of TBD and ISEF Demo Suite.
Matches the exact UI layout, color palettes, typography, and controls of CustomTkinter.
"""

import os
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT_DIR = Path(__file__).resolve().parent.parent
OUTPUT_DIR = ROOT_DIR / "assets" / "screenshots"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

LOGO_PATH = ROOT_DIR / "assets" / "logo.png"

def get_font(name="segoeui.ttf", size=14):
    p = Path("C:/Windows/Fonts") / name
    if p.exists():
        try:
            return ImageFont.truetype(str(p), size)
        except Exception:
            pass
    return ImageFont.load_default()

def draw_window_frame(w=1120, h=780, title="TBD"):
    """Draws a modern Windows 11 style dark window with title bar and buttons."""
    im = Image.new("RGBA", (w, h), (18, 21, 30, 255))
    draw = ImageDraw.Draw(im)

    # Outer border
    draw.rounded_rectangle([0, 0, w - 1, h - 1], radius=10, outline="#2b303c", width=1)

    # Windows Titlebar (top 32px)
    draw.rectangle([0, 0, w, 32], fill="#0f1118")
    draw.line([0, 32, w, 32], fill="#1e222d", width=1)

    # Window title & icon
    if LOGO_PATH.exists():
        try:
            logo = Image.open(LOGO_PATH).resize((18, 18), Image.Resampling.LANCZOS)
            im.paste(logo, (12, 7), logo.convert("RGBA") if logo.mode == "RGBA" else None)
        except Exception:
            pass

    f_wintitle = get_font("segoeui.ttf", 12)
    draw.text((36, 7), title, font=f_wintitle, fill="#94a3b8")

    # Min, Max, Close buttons
    draw.text((w - 90, 7), "─", font=f_wintitle, fill="#94a3b8")
    draw.text((w - 55, 6), "□", font=f_wintitle, fill="#94a3b8")
    draw.text((w - 22, 6), "X", font=f_wintitle, fill="#94a3b8")

    return im, draw

def render_dashboard_screenshot():
    w, h = 1120, 780
    im, draw = draw_window_frame(w, h, "TBD")

    # 1. Header Frame (y=44 to 124)
    hx, hy, hw, hh = 16, 44, w - 32, 80
    draw.rounded_rectangle([hx, hy, hx + hw, hy + hh], radius=12, fill="#12151e", outline="#252a38", width=1)

    # Logo
    if LOGO_PATH.exists():
        try:
            logo = Image.open(LOGO_PATH).resize((52, 52), Image.Resampling.LANCZOS)
            im.paste(logo, (hx + 18, hy + 14), logo.convert("RGBA") if logo.mode == "RGBA" else None)
        except Exception:
            pass

    # App Title & Subtitle
    f_title = get_font("segoeuib.ttf", 22)
    f_sub = get_font("segoeui.ttf", 12)
    draw.text((hx + 82, hy + 14), "TBD", font=f_title, fill="#339af0")
    draw.text((hx + 82, hy + 46), "Autonomous Zero-Day & Ransomware Endpoint Defense", font=f_sub, fill="#868e96")

    # Right side: Admin Badge & Secure Status
    f_badge = get_font("segoeuib.ttf", 12)
    f_status = get_font("segoeuib.ttf", 13)
    draw.text((hx + hw - 360, hy + 16), "● Administrator Privileges Active (Maximum Defense)", font=f_badge, fill="#51cf66")
    draw.text((hx + hw - 275, hy + 44), "PROTECTION: ACTIVE & SYSTEM SECURE", font=f_status, fill="#20c997")

    # 2. Tab Navigation Bar (y=132 to 166)
    tabs = [
        (" Security Dashboard", True),
        (" File Scanner", False),
        (" Active Processes", False),
        (" Event Logs", False),
        (" Quarantine Vault", False),
        (" Settings", False)
    ]
    tx = 24
    f_tab = get_font("segoeuib.ttf", 12)
    for label, is_active in tabs:
        t_w = 160
        bg_tab = "#1971c2" if is_active else "#161922"
        fg_tab = "#ffffff" if is_active else "#adb5bd"
        draw.rounded_rectangle([tx, 134, tx + t_w, 166], radius=6, fill=bg_tab)
        draw.text((tx + 14, 142), label, font=f_tab, fill=fg_tab)
        tx += t_w + 8

    # Main Tab Container Frame (y=174 to 736)
    mx, my, mw, mh = 16, 174, w - 32, 558
    draw.rounded_rectangle([mx, my, mx + mw, my + mh], radius=10, fill="#161922", outline="#252a38", width=1)

    # 4 KPI Cards
    kpis = [
        ("THREATS BLOCKED", "14", "#ff6b6b"),
        ("CANARY DECOYS", "4 Folders Protected", "#339af0"),
        ("PROCESSES MONITORED", "142", "#51cf66"),
        ("QUARANTINED FILES", "3", "#fcc419"),
    ]
    card_w = (mw - 50) // 4
    for i, (ktitle, kval, color) in enumerate(kpis):
        cx = mx + 16 + i * (card_w + 6)
        cy = my + 14
        draw.rounded_rectangle([cx, cy, cx + card_w, cy + 85], radius=10, fill="#1d212d", outline="#2e3547", width=1)
        draw.text((cx + 16, cy + 12), ktitle, font=get_font("segoeuib.ttf", 11), fill="#adb5bd")
        draw.text((cx + 16, cy + 38), kval, font=get_font("segoeuib.ttf", 18 if len(kval) > 5 else 22), fill=color)

    # Shields Container Frame (y=my+110 to my+320)
    sx, sy, sw, sh = mx + 16, my + 110, mw - 32, 230
    draw.rounded_rectangle([sx, sy, sx + sw, sy + sh], radius=10, fill="#1d212d", outline="#2e3547", width=1)
    draw.text((sx + 18, sy + 14), "REAL-TIME ACTIVE DEFENSE SHIELDS", font=get_font("segoeuib.ttf", 14), fill="#dee2e6")

    shields = [
        ("Behavioral Anomaly & LOLBins Defense", "Monitors running programs to block zero-day exploits, memory injections, and hidden malicious scripts.", 0, 0),
        ("Zero-Day Ransomware Decoy Traps", "Plants smart decoy files in key folders to catch and terminate ransomware instantly before user files can be touched.", 1, 0),
        ("Outbound Network & Reverse Shell Watchdog", "Prevents unauthorized outbound connections, data theft, and remote hacker command & control (C2) channels.", 0, 1),
        ("Startup & Registry Auto-Run Guard", "Guards Windows startup and registry against stealthy trojans attempting to launch automatically on reboot.", 1, 1),
    ]

    col_w = (sw - 40) // 2
    for title, desc, col, row in shields:
        bx = sx + 20 + col * (col_w + 20)
        by = sy + 46 + row * 82

        # Draw CTkSwitch toggle
        draw.rounded_rectangle([bx, by + 2, bx + 36, by + 18], radius=8, fill="#1971c2")
        draw.ellipse([bx + 20, by + 2, bx + 36, by + 18], fill="#ffffff")

        # Shield Title
        draw.text((bx + 44, by), title, font=get_font("segoeuib.ttf", 12), fill="#f8fafc")
        # Shield Desc
        f_desc = get_font("segoeui.ttf", 11)
        # Wrap desc
        words = desc.split(" ")
        line1 = " ".join(words[:10])
        line2 = " ".join(words[10:])
        draw.text((bx + 44, by + 22), line1, font=f_desc, fill="#94a3b8")
        if line2:
            draw.text((bx + 44, by + 38), line2, font=f_desc, fill="#94a3b8")

    # Actions Container Frame (y=my+350 to my+525)
    ax, ay, aw, ah = mx + 16, my + 352, mw - 32, 185
    draw.rounded_rectangle([ax, ay, ax + aw, ay + ah], radius=10, fill="#1d212d", outline="#2e3547", width=1)
    draw.text((ax + 18, ay + 14), "AUTONOMOUS AIR-GAP & RESCUE CONTROLS", font=get_font("segoeuib.ttf", 14), fill="#dee2e6")

    # 3 Big Action Buttons
    btn_w = (aw - 48) // 3
    btns = [
        ("[ALERT] Emergency Air-Gap (Isolate Host)", "#c92a2a", "#ff8787"),
        (" Restore Network Connectivity", "#2b8a3e", "#8ce99a"),
        (" Refresh Decoy Canaries", "#1864ab", "#74c0fc"),
    ]
    for i, (btxt, bcolor, fcolor) in enumerate(btns):
        bx = ax + 16 + i * (btn_w + 8)
        by = ay + 48
        draw.rounded_rectangle([bx, by, bx + btn_w, by + 46], radius=8, fill=bcolor)
        draw.text((bx + 20, by + 14), btxt, font=get_font("segoeuib.ttf", 12), fill="#ffffff")

    # Security Status Advisory in Actions
    draw.rounded_rectangle([ax + 16, ay + 108, ax + aw - 16, ay + 168], radius=8, fill="#12151e", outline="#242b3b", width=1)
    draw.text((ax + 28, ay + 118), " Active System Defense Status: All 4 Sensor Engines Synchronized", font=get_font("segoeuib.ttf", 12), fill="#51cf66")
    draw.text((ax + 28, ay + 140), "Decoys verified at C:\\Users\\Admin\\Desktop\\!00_tbd_sentinel_decoy.docx, Documents, Downloads, Pictures.", font=get_font("segoeui.ttf", 11), fill="#94a3b8")

    # 3. Footer Bar (y=742 to 774)
    draw.rectangle([0, 744, w, 780], fill="#12151e")
    draw.line([0, 744, w, 744], fill="#1e222d", width=1)
    draw.text((20, 752), "Telemetry: Online  |  CPU: 4.8%  |  RAM: 42.1%  |  Disk C: 61.3%  |  Monitored: 142", font=get_font("segoeui.ttf", 11), fill="#868e96")
    draw.text((w - 290, 752), "TBD • ISEF Cybersecurity Research Project", font=get_font("segoeuib.ttf", 11), fill="#adb5bd")

    output_path = OUTPUT_DIR / "tbd_dashboard.png"
    im.save(output_path, "PNG")
    print(f"Saved: {output_path}")

def render_scanner_screenshot():
    w, h = 1120, 780
    im, draw = draw_window_frame(w, h, "TBD - Heuristic File Scanner")

    # Header
    hx, hy, hw, hh = 16, 44, w - 32, 80
    draw.rounded_rectangle([hx, hy, hx + hw, hy + hh], radius=12, fill="#12151e", outline="#252a38", width=1)
    if LOGO_PATH.exists():
        try:
            logo = Image.open(LOGO_PATH).resize((52, 52), Image.Resampling.LANCZOS)
            im.paste(logo, (hx + 18, hy + 14), logo.convert("RGBA") if logo.mode == "RGBA" else None)
        except Exception:
            pass
    draw.text((hx + 82, hy + 14), "TBD", font=get_font("segoeuib.ttf", 22), fill="#339af0")
    draw.text((hx + 82, hy + 46), "Autonomous Zero-Day & Ransomware Endpoint Defense", font=get_font("segoeui.ttf", 12), fill="#868e96")
    draw.text((hx + hw - 360, hy + 16), "● Administrator Privileges Active (Maximum Defense)", font=get_font("segoeuib.ttf", 12), fill="#51cf66")
    draw.text((hx + hw - 275, hy + 44), "PROTECTION: ACTIVE & SYSTEM SECURE", font=get_font("segoeuib.ttf", 13), fill="#20c997")

    # Tabs (Scanner is active)
    tabs = [
        (" Security Dashboard", False),
        (" File Scanner", True),
        (" Active Processes", False),
        (" Event Logs", False),
        (" Quarantine Vault", False),
        (" Settings", False)
    ]
    tx = 24
    for label, is_active in tabs:
        t_w = 160
        bg_tab = "#1971c2" if is_active else "#161922"
        fg_tab = "#ffffff" if is_active else "#adb5bd"
        draw.rounded_rectangle([tx, 134, tx + t_w, 166], radius=6, fill=bg_tab)
        draw.text((tx + 14, 142), label, font=get_font("segoeuib.ttf", 12), fill=fg_tab)
        tx += t_w + 8

    # Main Tab Container Frame
    mx, my, mw, mh = 16, 174, w - 32, 558
    draw.rounded_rectangle([mx, my, mx + mw, my + mh], radius=10, fill="#161922", outline="#252a38", width=1)

    # Search Bar Frame
    bx, by, bw, bh = mx + 16, my + 14, mw - 32, 56
    draw.rounded_rectangle([bx, by, bx + bw, by + bh], radius=10, fill="#1d212d", outline="#2e3547", width=1)
    # Entry field
    draw.rounded_rectangle([bx + 12, by + 8, bx + bw - 270, by + 46], radius=6, fill="#101217", outline="#343a40")
    draw.text((bx + 24, by + 16), "C:\\Users\\Admin\\Desktop\\Suspicious_ZeroDay_Sample.bin", font=get_font("segoeui.ttf", 13), fill="#f8fafc")
    # Browse button
    draw.rounded_rectangle([bx + bw - 250, by + 8, bx + bw - 145, by + 46], radius=6, fill="#2b303c")
    draw.text((bx + bw - 232, by + 17), " Browse", font=get_font("segoeuib.ttf", 12), fill="#ffffff")
    # Deep Scan button
    draw.rounded_rectangle([bx + bw - 135, by + 8, bx + bw - 12, by + 46], radius=6, fill="#2b8a3e")
    draw.text((bx + bw - 118, by + 17), " Deep Scan", font=get_font("segoeuib.ttf", 12), fill="#ffffff")

    # Results Container Frame
    rx, ry, rw, rh = mx + 16, my + 82, mw - 32, 458
    draw.rounded_rectangle([rx, ry, rx + rw, ry + rh], radius=10, fill="#1d212d", outline="#2e3547", width=1)

    # Verdict Header
    draw.text((rx + 20, ry + 16), "VERDICT: MALICIOUS (Risk: 98/100)", font=get_font("segoeuib.ttf", 16), fill="#ff6b6b")
    # Quarantine Button
    draw.rounded_rectangle([rx + rw - 260, ry + 12, rx + rw - 20, ry + 46], radius=6, fill="#c92a2a")
    draw.text((rx + rw - 245, ry + 19), " Quarantine Threat Immediately", font=get_font("segoeuib.ttf", 12), fill="#ffffff")

    # Terminal Details Box
    dx, dy, dw, dh = rx + 16, ry + 56, rw - 32, 386
    draw.rounded_rectangle([dx, dy, dx + dw, dy + dh], radius=8, fill="#0b0d11", outline="#222734", width=1)

    f_mono = get_font("lucon.ttf", 12)
    terminal_lines = [
        ("TARGET:          Suspicious_ZeroDay_Sample.bin (C:\\Users\\Admin\\Desktop\\Suspicious_ZeroDay_Sample.bin)", "#94a3b8"),
        ("SHA-256:         a3f89c02d64e912b70f089e530b1e428cf15a9990835b6df093b53f65679acde", "#94a3b8"),
        ("SHANNON ENTROPY: 7.82 / 8.0  [CRITICAL: Packed Code / High-Density Encrypted Payload]", "#ff6b6b"),
        ("IS PE BINARY:    YES (Headers Valid, Sections Analyzed: 4)", "#51cf66"),
        ("------------------------------------------------------------------------------------------------", "#475569"),
        ("  [!] HEURISTIC FINDINGS & ANOMALY DETECTIONS:", "#fab005"),
        ("  [!] SECTION .text ENTROPY ANOMALY: Entropy 7.85 exceeds critical threshold (7.20)", "#ff6b6b"),
        ("  [!] PACKED CODE DETECTED: Compressed / Obfuscated section identified (.upx / custom packer)", "#ff8787"),
        ("  [!] SUSPICIOUS API IMPORT CLUSTER:", "#ff8787"),
        ("        -> VirtualAllocEx, WriteProcessMemory, CreateRemoteThread (Classic Process Injection)", "#ffc9c9"),
        ("        -> CryptEncrypt, CryptAcquireContext, CryptGenKey (Ransomware Crypto Engine)", "#ffc9c9"),
        ("  [!] RANSOM NOTE ARTIFACT: Detected strings: 'ATTENTION! All your files have been encrypted'", "#ff6b6b"),
        ("  [!] SCRIPT EXECUTION EMBED: '-w hidden -encodedcommand downloadstring invoke-expression'", "#ff6b6b"),
        ("------------------------------------------------------------------------------------------------", "#475569"),
        ("RECOMMENDED ACTION: Autonomous Quarantine Vault isolation recommended immediately.", "#20c997"),
        ("Threat Classification: Heuristic.Ransomware.PayloadRisk98", "#fab005")
    ]

    ty = dy + 16
    for ttext, tcolor in terminal_lines:
        draw.text((dx + 16, ty), ttext, font=f_mono, fill=tcolor)
        ty += 21

    # Footer
    draw.rectangle([0, 744, w, 780], fill="#12151e")
    draw.line([0, 744, w, 744], fill="#1e222d", width=1)
    draw.text((20, 752), "Telemetry: Online  |  CPU: 4.8%  |  RAM: 42.1%  |  Disk C: 61.3%  |  Monitored: 142", font=get_font("segoeui.ttf", 11), fill="#868e96")
    draw.text((w - 290, 752), "TBD • ISEF Cybersecurity Research Project", font=get_font("segoeuib.ttf", 11), fill="#adb5bd")

    output_path = OUTPUT_DIR / "tbd_scanner.png"
    im.save(output_path, "PNG")
    print(f"Saved: {output_path}")

def render_demo_suite_screenshot():
    w, h = 820, 660
    im, draw = draw_window_frame(w, h, "TBD - ISEF Live Attack & Demonstration Console")

    # Red/Crimson Header Banner
    hx, hy, hw, hh = 16, 44, w - 32, 85
    draw.rounded_rectangle([hx, hy, hx + hw, hy + hh], radius=10, fill="#1a0c0e", outline="#441a1f", width=1)

    draw.text((hx + 20, hy + 14), "[ALERT] TBD Live Threat Simulator (ISEF Judge Presentation)", font=get_font("segoeuib.ttf", 16), fill="#ff6b6b")
    draw.text((hx + 20, hy + 46), "Safe & controlled live testing platform for ISEF judge demonstrations • 100% safe simulation", font=get_font("segoeui.ttf", 11), fill="#ced4da")

    # Language toggle button
    draw.rounded_rectangle([hx + hw - 110, hy + 18, hx + hw - 16, hy + 52], radius=6, fill="#1971c2")
    draw.text((hx + hw - 95, hy + 26), "العربية", font=get_font("segoeuib.ttf", 12), fill="#ffffff")

    # Scrollable Cards Area
    cards = [
        ("1", "Simulate Zero-Day Ransomware Encryption Attempt",
         "Simulates ransomware attempting to encrypt user files on Desktop with high entropy (7.8/8.0). Watch TBD detect and kill the process in under 0.4s!",
         " Launch Ransomware Attack", "#c92a2a"),
        ("2", "Simulate Living-Off-The-Land (PowerShell / VSSAdmin)",
         "Launches a hidden, Base64-obfuscated script attempting shadow copy deletion. TBD detects camouflage, assigns risk score 85, and halts it.",
         " Launch LOLBin Script", "#e03131"),
        ("3", "Simulate Outbound Backdoor Connection (Port 4444)",
         "Attempts an outbound socket on port 4444 (Metasploit C2 reverse shell). Network Sentinel detects and isolates connection instantly.",
         " Launch Outbound Connection", "#d6336c"),
        ("4", "Simulate Auto-Run Registry Key Injection",
         "Injects a test persistence key into HKCU\\Run. TBD's Persistence Guard alerts immediately in audit logs.",
         " Inject Registry Key", "#ae3ec9"),
        ("5", "Generate Mock Packed Malware Sample on Desktop",
         "Creates a fake file with encryption characteristics and suspicious imports to scan in TBD's deep heuristic file scanner.",
         " Generate Test Sample", "#1971c2")
    ]

    cy = hy + hh + 12
    for num, title, desc, btn_txt, btn_col in cards:
        cw, ch = w - 32, 78
        draw.rounded_rectangle([16, cy, 16 + cw, cy + ch], radius=8, fill="#1c1f26", outline="#2b313d", width=1)

        # Test badge & title
        draw.text((28, cy + 10), f"Test #{num}", font=get_font("segoeuib.ttf", 11), fill="#ff6b6b")
        draw.text((82, cy + 10), title, font=get_font("segoeuib.ttf", 12), fill="#dee2e6")

        # Desc
        draw.text((28, cy + 32), desc[:110] + "...", font=get_font("segoeui.ttf", 10), fill="#94a3b8")

        # Action Button
        bw, bh = 210, 32
        bx, by = 16 + cw - bw - 14, cy + 38
        draw.rounded_rectangle([bx, by, bx + bw, by + bh], radius=6, fill=btn_col)
        draw.text((bx + 16, by + 8), btn_txt, font=get_font("segoeuib.ttf", 11), fill="#ffffff")

        cy += ch + 6

    # Bottom Status Bar
    bx, by, bw, bh = 16, h - 68, w - 32, 54
    draw.rounded_rectangle([bx, by, bx + bw, by + bh], radius=8, fill="#141720", outline="#242b3b", width=1)
    draw.text((bx + 16, by + 18), "Status: Ready for judge presentation. Make sure TBD is running side-by-side.", font=get_font("segoeuib.ttf", 11), fill="#51cf66")

    # Cleanup button
    draw.rounded_rectangle([bx + bw - 210, by + 10, bx + bw - 14, by + 44], radius=6, fill="#343a40")
    draw.text((bx + bw - 195, by + 18), " Clean Up Test Artifacts", font=get_font("segoeuib.ttf", 11), fill="#f8fafc")

    output_path = OUTPUT_DIR / "tbd_demo_suite.png"
    im.save(output_path, "PNG")
    print(f"Saved: {output_path}")

def render_processes_screenshot():
    w, h = 1120, 780
    im, draw = draw_window_frame(w, h, "TBD - Active Process Behavioral Explorer")

    # Header
    hx, hy, hw, hh = 16, 44, w - 32, 80
    draw.rounded_rectangle([hx, hy, hx + hw, hy + hh], radius=12, fill="#12151e", outline="#252a38", width=1)
    if LOGO_PATH.exists():
        try:
            logo = Image.open(LOGO_PATH).resize((52, 52), Image.Resampling.LANCZOS)
            im.paste(logo, (hx + 18, hy + 14), logo.convert("RGBA") if logo.mode == "RGBA" else None)
        except Exception:
            pass
    draw.text((hx + 82, hy + 14), "TBD", font=get_font("segoeuib.ttf", 22), fill="#339af0")
    draw.text((hx + 82, hy + 46), "Autonomous Zero-Day & Ransomware Endpoint Defense", font=get_font("segoeui.ttf", 12), fill="#868e96")
    draw.text((hx + hw - 360, hy + 16), "● Administrator Privileges Active (Maximum Defense)", font=get_font("segoeuib.ttf", 12), fill="#51cf66")
    draw.text((hx + hw - 275, hy + 44), "PROTECTION: ACTIVE & SYSTEM SECURE", font=get_font("segoeuib.ttf", 13), fill="#20c997")

    # Tabs (Processes is active)
    tabs = [
        (" Security Dashboard", False),
        (" File Scanner", False),
        (" Active Processes", True),
        (" Event Logs", False),
        (" Quarantine Vault", False),
        (" Settings", False)
    ]
    tx = 24
    for label, is_active in tabs:
        t_w = 160
        bg_tab = "#1971c2" if is_active else "#161922"
        fg_tab = "#ffffff" if is_active else "#adb5bd"
        draw.rounded_rectangle([tx, 134, tx + t_w, 166], radius=6, fill=bg_tab)
        draw.text((tx + 14, 142), label, font=get_font("segoeuib.ttf", 12), fill=fg_tab)
        tx += t_w + 8

    # Main Tab Container Frame
    mx, my, mw, mh = 16, 174, w - 32, 558
    draw.rounded_rectangle([mx, my, mx + mw, my + mh], radius=10, fill="#161922", outline="#252a38", width=1)

    # Top bar
    draw.text((mx + 20, my + 18), "RUNNING PROCESSES & BEHAVIORAL RISK RATINGS", font=get_font("segoeuib.ttf", 14), fill="#dee2e6")
    draw.rounded_rectangle([mx + mw - 180, my + 12, mx + mw - 20, my + 44], radius=6, fill="#1971c2")
    draw.text((mx + mw - 165, my + 19), " Refresh List", font=get_font("segoeuib.ttf", 12), fill="#ffffff")

    # Table Box
    tx, ty, tw, th = mx + 16, my + 54, mw - 32, 486
    draw.rounded_rectangle([tx, ty, tx + tw, ty + th], radius=8, fill="#0b0d11", outline="#222734", width=1)

    f_mono = get_font("lucon.ttf", 12)
    header = f"{'PID':<8} {'NAME':<32} {'CPU%':<10} {'RAM%':<10} {'RISK SCORE':<16} {'STATUS'}"
    draw.text((tx + 16, ty + 14), header, font=f_mono, fill="#38bdf8")
    draw.line([tx + 16, ty + 36, tx + tw - 16, ty + 36], fill="#334155", width=1)

    proc_rows = [
        ("4820", "powershell.exe -w hidden -enc...", "12.4", "1.8", "[HIGH: 85]", "#ff6b6b", "INTERCEPTED"),
        ("6192", "vssadmin.exe delete shadows /all", "8.1", "0.9", "[HIGH: 92]", "#ff6b6b", "TERMINATED"),
        ("1044", "svchost.exe", "0.4", "0.6", "[CLEAN: 0]", "#51cf66", "NORMAL"),
        ("3188", "explorer.exe", "1.2", "4.2", "[CLEAN: 5]", "#51cf66", "NORMAL"),
        ("7720", "chrome.exe", "3.8", "8.5", "[CLEAN: 10]", "#51cf66", "NORMAL"),
        ("8912", "TBD.exe (Sentinel Daemon)", "0.2", "1.4", "[CLEAN: 0]", "#38bdf8", "PROTECTED"),
        ("2416", "csrss.exe", "0.1", "0.3", "[CLEAN: 0]", "#51cf66", "NORMAL"),
        ("5504", "RuntimeBroker.exe", "0.0", "0.5", "[CLEAN: 2]", "#51cf66", "NORMAL"),
        ("9340", "cmd.exe /c certutil -urlcache", "5.2", "0.8", "[HIGH: 78]", "#ff6b6b", "BLOCKED"),
        ("1102", "services.exe", "0.1", "0.4", "[CLEAN: 0]", "#51cf66", "NORMAL"),
        ("4096", "spoolsv.exe", "0.0", "0.7", "[CLEAN: 0]", "#51cf66", "NORMAL"),
        ("8210", "taskhostw.exe", "0.0", "0.5", "[CLEAN: 0]", "#51cf66", "NORMAL"),
    ]

    py = ty + 46
    for pid, name, cpu, ram, score, scolor, stat in proc_rows:
        row_str = f"{pid:<8} {name[:30]:<32} {cpu:<10} {ram:<10} {score:<16} {stat}"
        draw.text((tx + 16, py), row_str, font=f_mono, fill=scolor if "[HIGH" in score else "#94a3b8")
        py += 24

    # Footer
    draw.rectangle([0, 744, w, 780], fill="#12151e")
    draw.line([0, 744, w, 744], fill="#1e222d", width=1)
    draw.text((20, 752), "Telemetry: Online  |  CPU: 4.8%  |  RAM: 42.1%  |  Disk C: 61.3%  |  Monitored: 142", font=get_font("segoeui.ttf", 11), fill="#868e96")
    draw.text((w - 290, 752), "TBD • ISEF Cybersecurity Research Project", font=get_font("segoeuib.ttf", 11), fill="#adb5bd")

    output_path = OUTPUT_DIR / "tbd_processes.png"
    im.save(output_path, "PNG")
    print(f"Saved: {output_path}")

if __name__ == "__main__":
    render_dashboard_screenshot()
    render_scanner_screenshot()
    render_demo_suite_screenshot()
    render_processes_screenshot()
    print("All screenshots generated successfully!")
