"""
TBD Active Defense - Safe Attack Simulator for ISEF Demonstrations
Author: Mahmoud Hazem

This script demonstrates and verifies TBD's zero-day and behavioral defense capabilities
in a 100% safe, controlled, non-destructive sandbox manner.
"""

import os
import sys
import time
import subprocess
from pathlib import Path

# Add project root
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.heuristic_scanner import HeuristicScanner
from core.ransomware_shield import RansomwareShield

def banner():
    print("=" * 70)
    print("   TBD ACTIVE DEFENSE SYSTEM - SAFE ATTACK & DEMO SUITE (ISEF)")
    print("=" * 70)
    print("1. Simulate Zero-Day Ransomware Attack (Canary Decoy Tampering)")
    print("2. Generate Mock Encrypted/Packed Malware File & Run Deep Heuristics")
    print("3. Simulate Suspicious LOLBin Execution (PowerShell Obfuscation)")
    print("4. Exit")
    print("=" * 70)

def simulate_ransomware():
    print("\n[*] Initializing Ransomware Attack Simulation...")
    print("[*] Deploying RansomwareShield to watch canary bait...")

    alerts_caught = []
    def on_alert(cat, msg):
        alerts_caught.append((cat, msg))
        print(f"\n[!!!] DEFENSE ENGINE TRIGGERED: [{cat}] -> {msg}")

    shield = RansomwareShield(alert_callback=on_alert)
    shield.start()
    time.sleep(1.0)

    # Locate a planted canary
    target_canary = None
    for canary_path in shield.canaries:
        if canary_path.exists():
            target_canary = canary_path
            break

    if not target_canary:
        print("[-] No canary file found. Aborting.")
        shield.stop()
        return

    print(f"[+] Found active canary trap: {target_canary}")
    print("[+] Simulating malicious encryptor attempting to overwrite canary with high-entropy bytes...")

    # Overwrite canary with random high-entropy bytes (simulating AES ransomware encryption)
    random_bytes = os.urandom(1024)
    target_canary.write_bytes(random_bytes)

    print("[*] Waiting for sentinel detection...")
    time.sleep(1.5)

    if alerts_caught:
        print("\n[SUCCESS] Ransomware Shield successfully detected zero-day encryption attempt and mitigated it!")
    else:
        print("\n[-] Alert was not captured in time.")

    shield.stop()

def simulate_heuristic_scan():
    print("\n[*] Generating high-entropy packed mock file...")
    temp_malware = Path("tests/mock_threat_sample.bin")
    
    # Write payload containing high entropy + suspicious ransomware strings
    content = bytearray(os.urandom(2048))
    content += b" ATTENTION! All your files have been encrypted! Pay bitcoin to decrypt your files. "
    content += b" -w hidden -encodedcommand downloadstring "
    temp_malware.write_bytes(content)

    print(f"[+] Created mock sample: {temp_malware}")
    print("[*] Passing sample to Heuristic PE & String Scanner...")

    result = HeuristicScanner.scan_file(str(temp_malware))
    print("\n--- HEURISTIC SCAN RESULT ---")
    print(f"Verdict:         {result.get('verdict')}")
    print(f"Risk Score:      {result.get('risk_score')}/100")
    print(f"Shannon Entropy: {result.get('overall_entropy')}/8.0")
    print("Findings:")
    for f in result.get("findings", []):
        print(f"  - {f}")

    # Cleanup
    if temp_malware.exists():
        temp_malware.unlink()

def simulate_lolbin():
    print("\n[*] Simulating LOLBin PowerShell obfuscated command execution...")
    print("[*] Executing benign command disguised with '-windowstyle hidden -encodedcommand'...")
    # Harmless base64 command that just outputs a string
    encoded_hello = "V3JpdGUtSG9zdCAnVEJEIFRlc3Qn"  # Write-Host 'TBD Test'
    cmd = ["powershell.exe", "-w", "hidden", "-enc", encoded_hello]
    print(f"[+] Command: {' '.join(cmd)}")
    
    proc = subprocess.run(cmd, capture_output=True, text=True)
    print(f"[+] Subprocess completed with return code {proc.returncode}")
    print("[*] Note: The Behavioral Sentinel running in TBD GUI will catch and log this immediately!")

def main():
    while True:
        banner()
        choice = input("Select an option (1-4): ").strip()
        if choice == "1":
            simulate_ransomware()
        elif choice == "2":
            simulate_heuristic_scan()
        elif choice == "3":
            simulate_lolbin()
        elif choice == "4":
            print("Exiting simulator.")
            break
        else:
            print("Invalid option. Try again.")
        time.sleep(1)

if __name__ == "__main__":
    main()
