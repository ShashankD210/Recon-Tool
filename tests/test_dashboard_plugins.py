import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from recon_history import record_scan
from recon_dashboard import read_history, render_dashboard, serve
from recon_plugins import PluginError, run_plugins


class DashboardTests(unittest.TestCase):
    def test_dashboard_reads_history_and_escapes_untrusted_values(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "history.sqlite3"
            record_scan({
                "host": "<script>alert(1)</script>",
                "subdomains_found": ["a.example.com", "b.example.com"],
            }, str(database))

            rows = read_history(str(database))
            self.assertEqual(rows[0]["subdomain_count"], 2)
            page = render_dashboard(rows, database)
            self.assertNotIn("<script>alert(1)</script>", page)
            self.assertIn("&lt;script&gt;", page)
            self.assertNotIn("<script", page)

            # SQLite read-only mode must not create or modify schema/data.
            self.assertEqual(len(read_history(str(database), limit=1)), 1)

    def test_missing_database_returns_empty_history(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(read_history(str(Path(directory) / "missing.db")), [])

    def test_dashboard_refuses_non_loopback_bind(self):
        with self.assertRaisesRegex(ValueError, "loopback only"):
            serve("unused.db", host="0.0.0.0")


class PluginLoaderTests(unittest.TestCase):
    class FakeEntryPoint:
        name = "sample"

        def __init__(self, function):
            self.function = function
            self.loaded = False

        def load(self):
            self.loaded = True
            return self.function

    def test_plugins_are_not_loaded_without_explicit_opt_in(self):
        with patch("recon_plugins.entry_points") as mocked:
            self.assertEqual(run_plugins({"target": "example.com"}, []), {})
            mocked.assert_not_called()

    def test_only_requested_plugin_runs_on_a_copy(self):
        report = {"target": "example.com"}
        entry = self.FakeEntryPoint(lambda data: {"target": data["target"]})
        with patch("recon_plugins.entry_points", return_value=[entry]):
            result = run_plugins(report, ["sample"])
        self.assertTrue(entry.loaded)
        self.assertEqual(result, {"sample": {"target": "example.com"}})
        self.assertEqual(report, {"target": "example.com"})

    def test_missing_plugin_is_rejected(self):
        with patch("recon_plugins.entry_points", return_value=[]):
            with self.assertRaisesRegex(PluginError, "found 0"):
                run_plugins({}, ["not-installed"])

    def test_plugin_output_must_be_a_dictionary(self):
        entry = self.FakeEntryPoint(lambda data: ["not", "a", "dict"])
        with patch("recon_plugins.entry_points", return_value=[entry]):
            with self.assertRaisesRegex(PluginError, "TypeError"):
                run_plugins({}, ["sample"])

    def test_plugin_result_size_is_bounded(self):
        entry = self.FakeEntryPoint(lambda data: {"payload": "x" * 70000})
        with patch("recon_plugins.entry_points", return_value=[entry]):
            with self.assertRaisesRegex(PluginError, "ValueError"):
                run_plugins({}, ["sample"])


if __name__ == "__main__":
    unittest.main()
