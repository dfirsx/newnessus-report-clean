import sqlite3
import unittest
from pathlib import Path


class AIUsageSchemaTests(unittest.TestCase):
    def setUp(self):
        schema = Path(__file__).parents[1] / "data" / "schema.sql"
        self.conn = sqlite3.connect(":memory:")
        self.conn.executescript(schema.read_text(encoding="utf-8"))

    def tearDown(self):
        self.conn.close()

    def test_ai_token_rows_store_model_pricing_and_usage(self):
        columns = {row[1] for row in self.conn.execute("PRAGMA table_info(ai_tokens)")}
        self.assertTrue({"model", "input_rate_per_1m", "output_rate_per_1m", "estimated_cost_usd"}.issubset(columns))
        self.conn.execute("""INSERT INTO ai_tokens
            (source_id,kind,prompt_tokens,completion_tokens,total_tokens,model,
             input_rate_per_1m,output_rate_per_1m,estimated_cost_usd,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (7, "narasi_grup", 1000, 500, 1500, "model-test", 2.0, 4.0, 0.004, "2026-12-02 10:00:00"))
        row = self.conn.execute("SELECT model,total_tokens,estimated_cost_usd FROM ai_tokens").fetchone()
        self.assertEqual(row, ("model-test", 1500, 0.004))

    def test_report_stores_token_snapshot(self):
        columns = {row[1] for row in self.conn.execute("PRAGMA table_info(reports)")}
        self.assertTrue({"source_id", "ai_prompt_tokens", "ai_completion_tokens", "ai_total_tokens", "ai_requests", "ai_cost_usd"}.issubset(columns))
        self.conn.execute("""INSERT INTO reports
            (name,html,created_at,source_id,ai_prompt_tokens,ai_completion_tokens,
             ai_total_tokens,ai_requests,ai_cost_usd)
            VALUES(?,?,?,?,?,?,?,?,?)""",
            ("Assessment A", "<html></html>", "2026-12-02 10:00:00", 7, 1000, 500, 1500, 3, 0.004))
        row = self.conn.execute("SELECT source_id,ai_total_tokens,ai_requests FROM reports").fetchone()
        self.assertEqual(row, (7, 1500, 3))


if __name__ == "__main__":
    unittest.main()
