import sqlite3
import tempfile
import unittest
from pathlib import Path

from lib.integrated_v7 import db as db_module
from lib.integrated_v7.rulebook import seed_rulebook, map_many, stats
from lib.integrated_v7.summary import consolidate_findings


class RulebookIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_path = db_module.DATABASE_PATH
        db_module.DATABASE_PATH = Path(self.tmp.name) / "test.db"
        conn = sqlite3.connect(db_module.DATABASE_PATH)
        conn.executescript('''
            CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL DEFAULT '');
            CREATE TABLE rulebook_findings(finding_name_en TEXT PRIMARY KEY,finding_name_id TEXT NOT NULL DEFAULT '',severity TEXT NOT NULL DEFAULT '',cvss_v4_score REAL NOT NULL DEFAULT 0,cvss_v4_vector TEXT NOT NULL DEFAULT '',description_id TEXT NOT NULL DEFAULT '',impact_id TEXT NOT NULL DEFAULT '',recommendation_id TEXT NOT NULL DEFAULT '',owasp_category TEXT NOT NULL DEFAULT '',"references" TEXT NOT NULL DEFAULT '');
            CREATE TABLE rulebook_rules(plugin_name TEXT PRIMARY KEY,finding_name_en TEXT NOT NULL,software_name TEXT NOT NULL DEFAULT '');
        ''')
        conn.commit(); conn.close()
        seed_rulebook(force=True)

    def tearDown(self):
        db_module.DATABASE_PATH = self.old_path
        self.tmp.cleanup()

    def test_workbook_import_and_plugin_mapping(self):
        result = map_many(["TLS Version 1.0 Protocol Detection", "plugin tidak dikenal"] )
        self.assertEqual(result["TLS Version 1.0 Protocol Detection"]["confidence"], "exact")
        self.assertEqual(result["TLS Version 1.0 Protocol Detection"]["finding_name_en"], "Weak SSL/TLS Configuration")
        self.assertEqual(result["plugin tidak dikenal"]["confidence"], "none")
        self.assertGreater(stats()["rules"], 700)

    def test_consolidation_keeps_unverifiable_version_findings(self):
        findings = [
            {"plugin_id":"1","plugin_name":"Apache HTTP Server < 2.4.50","severity":3,"hosts":["192.0.2.1"],"ports":["443 / tcp"],"output":"Installed version: 2.4.49\nFixed version: 2.4.54"},
            {"plugin_id":"2","plugin_name":"Apache HTTP Server < 2.4.51","severity":4,"hosts":["192.0.2.2"],"ports":["80 / tcp"],"output":"Installed version: 2.4.49\nFixed version: 2.4.54"},
            {"plugin_id":"3","plugin_name":"PHP < 8.1","severity":2,"hosts":["192.0.2.3"],"ports":["443 / tcp"],"output":"No installed version reported"},
        ]
        result, meta = consolidate_findings(findings)
        self.assertEqual(meta["stats"]["groups"], 1)
        merged = next(x for x in result if x.get("_consolidated"))
        self.assertEqual(len(merged.get("_members", [])), 2)
        self.assertTrue(any(x.get("_consolidation_warning") for x in result))
        self.assertEqual(len(findings), 3)  # input/raw data tidak dimutasi


if __name__ == "__main__":
    unittest.main()
