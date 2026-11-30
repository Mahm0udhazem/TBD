"""
TBD: Autonomous Threat Defense & Endpoint Sentinel (NGAV/EDR)
Author: Mahmoud Hazem

Next-Generation Antivirus (NGAV) and Host-based Intrusion Prevention System (HIPS).
Features:
- Zero-Day Ransomware Canary Traps & Shannon Entropy Real-Time Analysis
- Behavioral Process & LOLBins Sentinel
- Heuristic PE Static Analyzer (Section Entropy, Import API Analysis)
- Outbound Reverse Shell & C2 Watchdog
- Persistence & Registry Guard
- Safe XOR Payload Quarantine Vault
- Autonomous System Isolation (Air-Gap) & Network Restoration
"""

import sys
import os

# Ensure current working directory is in sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.privilege import ensure_privileges
from ui.main_window import MainWindow

def main():
    # Ask the OS for elevated privileges through its normal prompt.
    if not ensure_privileges():
        return
    app = MainWindow()
    app.protocol("WM_DELETE_WINDOW", app.on_closing)
    app.mainloop()

if __name__ == "__main__":
    main()
