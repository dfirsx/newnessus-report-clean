import sqlite3
import unittest
from pathlib import Path


class SchemaTests(unittest.TestCase):
    def test_schema_creates_assessment_scoped_narratives(self):
        schema = Path(__file__).parents[1] / "data" / "schema.sql"
        conn = sqlite3.connect(":memory:")
        conn.executescript(schema.read_text(encoding="utf-8"))
        conn.execute("INSERT INTO sources(kind,name,created_at) VALUES('upload','A','now')")
        source_a = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn.execute("INSERT INTO groups(name,created_at) VALUES('TLS','now')")
        group_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn.execute("""INSERT INTO group_narratives
            (source_id,group_id,severity,description,updated_at)
            VALUES(?,?,?,?,?)""", (source_a, group_id, "High", "A narrative", "now"))
        self.assertEqual(
            conn.execute("SELECT severity FROM group_narratives WHERE source_id=?", (source_a,)).fetchone()[0],
            "High",
        )
        conn.close()

    def test_schema_creates_root_cause_correlation_tables(self):
        schema = Path(__file__).parents[1] / "data" / "schema.sql"
        conn = sqlite3.connect(":memory:")
        conn.executescript(schema.read_text(encoding="utf-8"))
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertIn("correlation_cases", tables)
        self.assertIn("correlation_case_findings", tables)
        conn.execute("INSERT INTO sources(kind,name,created_at) VALUES('upload','A','now')")
        source_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn.execute("INSERT INTO groups(name,created_at) VALUES('TLS','now')")
        group_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn.execute("""INSERT INTO correlation_cases
            (source_id,group_id,title,root_cause,rationale,confidence,status,created_at)
            VALUES(?,?,?,?,?,?,?,?)""",
            (source_id, group_id, "Weak TLS", "Legacy TLS enabled", "Two related plugins", .92, "proposed", "now"))
        case_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn.execute("INSERT INTO findings(source_id,plugin_id,plugin_name) VALUES(?,?,?)",
                     (source_id, "100", "TLS finding"))
        finding_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn.execute("INSERT INTO correlation_case_findings(case_id,finding_id) VALUES(?,?)",
                     (case_id, finding_id))
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM correlation_case_findings WHERE case_id=?", (case_id,)).fetchone()[0], 1)
        conn.close()


if __name__ == "__main__":
    unittest.main()
