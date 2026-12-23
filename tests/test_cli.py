import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def run_cli(*args):
    return subprocess.run([sys.executable, "-m", "access_log_analyzer", *map(str, args)], cwd=ROOT, capture_output=True, text=True)


class CommandLineTests(unittest.TestCase):
    def test_synthetic_example(self):
        result = run_cli("examples/access_logs.json", "--window", 5)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["summary"], {"records": 16, "accepted": 13, "rejected": 3})
        self.assertEqual(report["flagged_locations"], ["Archive"])
        self.assertEqual(report["first_successful_access"]["Lobby"], {"time": 540, "credential_identifier": "badge-101"})

    def test_location_and_event_filter(self):
        result = run_cli("examples/access_logs.json", "--location", "Lobby", "--event", "DOOR_OPEN")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["timelines"], {"Lobby": ["541: DOOR_OPEN"]})
        self.assertEqual(report["flagged_locations"], [])

    def test_invalid_json_and_wrong_top_level(self):
        for content in ("{broken", "{}", "null"):
            with self.subTest(content=content), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "logs.json"
                path.write_text(content, encoding="utf-8")
                result = run_cli(path)
                self.assertEqual(result.returncode, 2)
                self.assertIn("error:", result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def test_missing_file_and_invalid_window(self):
        for args in (("missing-file.json",), ("examples/access_logs.json", "--window", "0")):
            with self.subTest(args=args):
                result = run_cli(*args)
                self.assertEqual(result.returncode, 2)
                self.assertNotIn("Traceback", result.stderr)

    def test_help(self):
        result = run_cli("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("--window", result.stdout)


if __name__ == "__main__":
    unittest.main()
