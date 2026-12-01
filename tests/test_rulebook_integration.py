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

    def test_apache_findings_are_preserved_individually(self):
        findings = [
            {"id": 10, "plugin_id": "100995", "plugin_name": "Apache 2.4.x < 2.4.25 Multiple Vulnerabilities",
             "severity": 4, "hosts": ["192.0.2.10"], "ports": ["443 / tcp"],
             "outputs": {"192.0.2.10": "Installed version: 2.4.10\nFixed version: 2.4.26"}},
            {"id": 11, "plugin_id": "101788", "plugin_name": "Apache 2.4.x < 2.4.27 Multiple Vulnerabilities",
             "severity": 3, "hosts": ["192.0.2.11"], "ports": ["80 / tcp"],
             "outputs": {"192.0.2.11": "Installed version: 2.4.10\nFixed version: 2.4.27"}},
            {"id": 12, "plugin_id": "122060", "plugin_name": "Apache 2.4.x < 2.4.33 Multiple Vulnerabilities",
             "severity": 2, "hosts": ["192.0.2.12"], "ports": ["8080 / tcp"],
             "outputs": {"192.0.2.12": "Installed version: 2.4.10\nFixed version: 2.4.33"}},
        ]
        result, meta = consolidate_findings(findings)
        apache = [x for x in result if str(x.get("plugin_id", "")).isdigit() and "Apache" in x.get("plugin_name", "")]
        self.assertEqual({x["plugin_id"] for x in apache}, {"100995", "101788", "122060"})
        self.assertEqual([x["severity"] for x in sorted(apache, key=lambda x: x["plugin_id"])], [4, 3, 2])
        self.assertTrue(all(x.get("_consolidation_group") for x in apache))
        self.assertEqual(meta["stats"]["apache_plugins_preserved"], 3)
        self.assertEqual(meta["stats"]["after"], 3)

    def test_apache_version_can_be_read_from_per_host_outputs(self):
        findings = [{
            "plugin_id": "103838", "plugin_name": "Apache 2.4.x < 2.4.28 HTTP Vulnerability (OptionsBleed)",
            "severity": 3, "hosts": ["192.0.2.20"], "ports": ["443 / tcp"],
            "outputs": {"192.0.2.20": "Installed version : 2.4.10\nFixed version : 2.4.28"},
        }]
        result, meta = consolidate_findings(findings)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["plugin_id"], "103838")
        self.assertTrue(result[0].get("_consolidation_group"))
        self.assertEqual(meta["stats"]["apache_plugins_preserved"], 1)

    def test_consolidation_keeps_unverifiable_version_findings(self):
        findings = [
            {"plugin_id":"1","plugin_name":"Apache HTTP Server < 2.4.50","severity":3,"hosts":["192.0.2.1"],"ports":["443 / tcp"],"output":"Installed version: 2.4.49\nFixed version: 2.4.54"},
            {"plugin_id":"2","plugin_name":"Apache HTTP Server < 2.4.51","severity":4,"hosts":["192.0.2.2"],"ports":["80 / tcp"],"output":"Installed version: 2.4.49\nFixed version: 2.4.54"},
            {"plugin_id":"3","plugin_name":"PHP < 8.1","severity":2,"hosts":["192.0.2.3"],"ports":["443 / tcp"],"output":"No installed version reported"},
        ]
        result, meta = consolidate_findings(findings)
        self.assertEqual(meta["stats"]["groups"], 1)
        apache = [x for x in result if x.get("plugin_id") in {"1", "2"}]
        self.assertEqual({x["plugin_id"] for x in apache}, {"1", "2"})
        self.assertTrue(all(x.get("_consolidation_group") for x in apache))
        self.assertTrue(any(x.get("_consolidation_warning") for x in result))
        self.assertEqual(len(findings), 3)  # input/raw data tidak dimutasi


    def test_all_recognized_software_products_are_preserved_individually(self):
        findings = [
            {"plugin_id": "php-1", "plugin_name": "PHP < 8.1 Multiple Vulnerabilities",
             "severity": 4, "hosts": ["192.0.2.31"], "ports": ["443 / tcp"],
             "output": "Installed version: 8.0.28\\nFixed version: 8.1.20"},
            {"plugin_id": "php-2", "plugin_name": "PHP < 8.2 Multiple Vulnerabilities",
             "severity": 3, "hosts": ["192.0.2.32"], "ports": ["443 / tcp"],
             "output": "Installed version: 8.0.28\\nFixed version: 8.2.12"},
            {"plugin_id": "ssl-1", "plugin_name": "OpenSSL < 1.1.1 Multiple Vulnerabilities",
             "severity": 2, "hosts": ["192.0.2.33"], "ports": ["443 / tcp"],
             "output": "Installed version: 1.0.2u\\nFixed version: 1.1.1w"},
            {"plugin_id": "tomcat-1", "plugin_name": "Apache Tomcat < 9.0.80 Multiple Vulnerabilities",
             "severity": 3, "hosts": ["192.0.2.34"], "ports": ["8080 / tcp"],
             "output": "Installed version: 9.0.70\\nFixed version: 9.0.80"},
        ]
        result, meta = consolidate_findings(findings)
        by_id = {str(x["plugin_id"]): x for x in result}
        self.assertEqual(set(by_id), {"php-1", "php-2", "ssl-1", "tomcat-1"})
        self.assertEqual(by_id["php-1"]["severity"], 4)
        self.assertEqual(by_id["php-2"]["severity"], 3)
        self.assertEqual(by_id["ssl-1"]["severity"], 2)
        self.assertEqual(by_id["tomcat-1"]["severity"], 3)
        self.assertTrue(all(x.get("_consolidation_group") for x in result))
        self.assertEqual(meta["stats"]["plugins_preserved_individually"], 4)
        self.assertEqual(meta["stats"]["plugins_merged"], 0)
        self.assertEqual(meta["stats"]["after"], len(findings))
        self.assertEqual(
            {x["_consolidation_product"] for x in result},
            {"PHP", "OpenSSL", "Apache Tomcat"},
        )

    def test_software_findings_without_installed_version_are_not_dropped(self):
        findings = [
            {"plugin_id": "php-a", "plugin_name": "PHP < 8.1 Multiple Vulnerabilities",
             "severity": 3, "hosts": ["192.0.2.41"], "output": "Fixed version: 8.1.20"},
            {"plugin_id": "ssl-a", "plugin_name": "OpenSSL < 1.1.1 Multiple Vulnerabilities",
             "severity": 4, "hosts": ["192.0.2.42"], "output": "Fixed version: 1.1.1w"},
        ]
        result, meta = consolidate_findings(findings)
        self.assertEqual({x["plugin_id"] for x in result}, {"php-a", "ssl-a"})
        self.assertTrue(all(x.get("_consolidation_warning") for x in result))
        self.assertEqual(meta["stats"]["after"], 2)



    def test_rulebook_software_name_extends_preservation_to_other_vendors(self):
        findings = [
            {"plugin_id": "vmware-1", "plugin_name": "VMware ESXi < 8.0.2 Multiple Vulnerabilities",
             "software_name": "VMware ESXi", "severity": 4,
             "hosts": ["192.0.2.51"], "output": "Installed version: 8.0.1\\nFixed version: 8.0.2"},
            {"plugin_id": "jenkins-1", "plugin_name": "Jenkins < 2.440 Multiple Vulnerabilities",
             "software_name": "Jenkins", "severity": 3,
             "hosts": ["192.0.2.52"], "output": "Installed version: 2.439\\nFixed version: 2.440"},
            {"plugin_id": "redis-1", "plugin_name": "Redis < 7.2.4 Multiple Vulnerabilities",
             "severity": 2, "hosts": ["192.0.2.53"],
             "output": "Installed version: 7.2.3\\nFixed version: 7.2.4"},
        ]
        result, meta = consolidate_findings(findings)
        by_id = {str(x["plugin_id"]): x for x in result}
        self.assertEqual(set(by_id), {"vmware-1", "jenkins-1", "redis-1"})
        self.assertEqual(by_id["vmware-1"]["_consolidation_product"], "VMware ESXi")
        self.assertEqual(by_id["jenkins-1"]["_consolidation_product"], "Jenkins")
        self.assertEqual(by_id["redis-1"]["_consolidation_product"], "Redis")
        self.assertEqual(meta["stats"]["plugins_preserved_individually"], 3)
        self.assertEqual(meta["stats"]["after"], 3)



if __name__ == "__main__":
    unittest.main()
