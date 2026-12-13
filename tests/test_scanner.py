#!/usr/bin/env python3
"""
Test suite for NetSentinel Network Security Scanner.
Run with: python -m pytest tests/ -v
Or:      python tests/test_scanner.py
"""

import unittest
import sys
import os

# Add parent directory to path so we can import netsentinel
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from netsentinel import NetSentinel, VERSION, DEFAULT_PORTS
except ImportError:
    print("[-] Cannot import netsentinel. Make sure you're in the project root.")
    sys.exit(1)


class TestNetSentinel(unittest.TestCase):
    """Test cases for NetSentinel scanner."""

    def setUp(self):
        """Set up test fixtures before each test."""
        self.target = "127.0.0.1"
        self.ports = "80,443,22"
        self.threads = 5

    def test_version_string(self):
        """Test that version is a non-empty string."""
        self.assertIsInstance(VERSION, str)
        self.assertTrue(len(VERSION) > 0)
        print(f"[+] Version: {VERSION}")

    def test_default_ports(self):
        """Test that default ports are defined."""
        self.assertIsInstance(DEFAULT_PORTS, str)
        self.assertTrue(len(DEFAULT_PORTS) > 0)
        print(f"[+] Default ports: {DEFAULT_PORTS}")

    def test_scanner_initialization(self):
        """Test that NetSentinel object can be created."""
        scanner = NetSentinel(self.target, self.ports, self.threads)
        self.assertEqual(scanner.target, self.target)
        self.assertEqual(scanner.ports, self.ports)
        self.assertEqual(scanner.threads, self.threads)
        self.assertEqual(scanner.results, [])
        self.assertEqual(scanner.vuln_count, 0)
        print("[+] Scanner initialized successfully")

    def test_logging_setup(self):
        """Test that logging is configured."""
        scanner = NetSentinel(self.target, self.ports, self.threads)
        self.assertIsNotNone(scanner.logger)
        self.assertTrue(os.path.exists("logs"))
        print("[+] Logging directory exists")

    def test_scan_localhost(self):
        """Test scanning localhost (should not crash)."""
        scanner = NetSentinel("127.0.0.1", "80,443,22", 5)
        try:
            results = scanner.scan_target()
            self.assertIsInstance(results, list)
            print(f"[+] Scan completed. Results: {len(results)} entries")
        except Exception as e:
            self.fail(f"Scan crashed with: {e}")

    def test_display_results_empty(self):
        """Test display_results with empty results."""
        scanner = NetSentinel(self.target, self.ports, self.threads)
        scanner.results = []
        # Should not crash
        scanner.display_results()
        print("[+] Display results (empty) - OK")

    def test_html_report_generation(self):
        """Test HTML report generation."""
        scanner = NetSentinel(self.target, self.ports, self.threads)
        scanner.results = [
            {
                "host": "127.0.0.1",
                "hostname": "localhost",
                "port": 80,
                "protocol": "tcp",
                "state": "open",
                "service": "http",
                "product": "Apache",
                "version": "2.4.41",
                "vulnerable": False,
                "vuln_note": ""
            }
        ]
        scanner.generate_html_report("test_report.html")
        report_path = os.path.join("reports", "test_report.html")
        self.assertTrue(os.path.exists(report_path))
        print(f"[+] HTML report generated: {report_path}")

    def test_invalid_target_handling(self):
        """Test that invalid target doesn't crash the scanner."""
        scanner = NetSentinel("999.999.999.999", "80", 1)
        try:
            results = scanner.scan_target()
            self.assertIsInstance(results, list)
            print("[+] Invalid target handled gracefully")
        except Exception as e:
            self.fail(f"Scanner crashed on invalid input: {e}")


def run_tests():
    """Run all tests and print summary."""
    print("\n" + "=" * 50)
    print("  NetSentinel Test Suite")
    print("=" * 50 + "\n")

    suite = unittest.TestLoader().loadTestsFromTestCase(TestNetSentinel)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)

    print("\n" + "=" * 50)
    if result.wasSuccessful():
        print("  ✅ All tests passed!")
    else:
        print(f"  ❌ {len(result.failures)} failures, {len(result.errors)} errors")
    print("=" * 50)

    return result.wasSuccessful()


if __name__ == "__main__":
    success = run_tests()
    sys.exit(0 if success else 1)
