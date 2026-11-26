import os
import sys
import unittest
import tempfile
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.system_controller import SystemController
from core.quarantine import QuarantineManager
from core.ransomware_shield import RansomwareShield
from core.behavioral_engine import BehavioralEngine
from core.heuristic_scanner import HeuristicScanner
from core.persistence_guard import PersistenceGuard

class TestTBDEngine(unittest.TestCase):

    def test_01_system_controller(self):
        """Test system telemetry and adapter detection."""
        telemetry = SystemController.get_system_telemetry()
        self.assertIn("cpu_percent", telemetry)
        self.assertIn("ram_percent", telemetry)
        self.assertIn("total_processes", telemetry)
        self.assertGreater(telemetry["total_processes"], 0)

        adapters = SystemController.get_network_adapters()
        self.assertIsInstance(adapters, list)

    def test_02_quarantine_manager(self):
        """Test secure XOR file quarantine and recovery."""
        with tempfile.NamedTemporaryFile(delete=False, suffix=".exe") as tmp:
            test_payload = b"MALICIOUS_TEST_PAYLOAD_MZ_HEADER_STRING"
            tmp.write(test_payload)
            tmp_path = tmp.name

        try:
            # 1. Quarantine
            success, msg = QuarantineManager.quarantine_file(tmp_path, "Test.Trojan.Mock", "UnitTest")
            self.assertTrue(success)
            self.assertFalse(os.path.exists(tmp_path))  # Original file must be gone

            # 2. Check in vault
            all_q = QuarantineManager.get_all_quarantined()
            found = [q for q in all_q if q["filename"] == os.path.basename(tmp_path)]
            self.assertEqual(len(found), 1)
            threat_id = found[0]["id"]

            # 3. Restore
            restore_success, restore_msg = QuarantineManager.restore_file(threat_id)
            self.assertTrue(restore_success)
            self.assertTrue(os.path.exists(tmp_path))
            # Verify payload wasn't corrupted by XOR
            self.assertEqual(Path(tmp_path).read_bytes(), test_payload)

            # 4. Clean up
            os.remove(tmp_path)
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

    def test_03_shannon_entropy_calculation(self):
        """Test mathematical Shannon entropy calculation."""
        # Low entropy (uniform repetitive bytes)
        low_entropy_data = b"AAAAAAAAAAAAAAAA" * 100
        low_h = RansomwareShield.calculate_entropy(low_entropy_data)
        self.assertAlmostEqual(low_h, 0.0, places=2)

        # High entropy (random / encrypted-like bytes)
        high_entropy_data = bytes([i % 256 for i in range(256 * 10)])
        high_h = RansomwareShield.calculate_entropy(high_entropy_data)
        self.assertGreater(high_h, 7.8)

    def test_04_heuristic_scanner_strings(self):
        """Test heuristic detection of ransomware ransom notes and malicious script patterns."""
        with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as tmp:
            mock_ransom_note = (
                b"ATTENTION! All your files have been encrypted using military grade AES-256.\n"
                b"To decrypt your files, download Tor Browser and pay Bitcoin to address...\n"
                b"README_DECRYPT.txt"
            )
            tmp.write(mock_ransom_note)
            tmp_path = tmp.name

        try:
            res = HeuristicScanner.scan_file(tmp_path)
            self.assertIn("verdict", res)
            self.assertIn("risk_score", res)
            self.assertEqual(res["verdict"], "MALICIOUS")
            self.assertGreaterEqual(res["risk_score"], 60)
            self.assertTrue(any("Ransomware signature phrase detected" in f for f in res["findings"]))
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

    def test_05_clean_file_scan(self):
        """Test that normal clean files are correctly labeled CLEAN."""
        with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as tmp:
            clean_content = b"This is a legitimate user document containing notes about ISEF 2026."
            tmp.write(clean_content)
            tmp_path = tmp.name

        try:
            res = HeuristicScanner.scan_file(tmp_path)
            self.assertEqual(res["verdict"], "CLEAN")
            self.assertEqual(res["risk_score"], 0)
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

if __name__ == "__main__":
    unittest.main()
