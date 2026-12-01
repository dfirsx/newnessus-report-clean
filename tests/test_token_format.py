import unittest

from lib.token_format import format_compact_tokens


class CompactTokenFormatTests(unittest.TestCase):
    def test_values_below_one_thousand_remain_full(self):
        self.assertEqual(format_compact_tokens(850), "850")
        self.assertEqual(format_compact_tokens(0), "0")

    def test_thousands_use_k_suffix(self):
        self.assertEqual(format_compact_tokens(1500), "1.5K")
        self.assertEqual(format_compact_tokens(25000), "25K")
        self.assertEqual(format_compact_tokens(850000), "850K")

    def test_millions_use_m_suffix(self):
        self.assertEqual(format_compact_tokens(1250000), "1.25M")
        self.assertEqual(format_compact_tokens(12500000), "12.5M")

    def test_negative_and_invalid_values(self):
        self.assertEqual(format_compact_tokens(-1500), "-1.5K")
        self.assertEqual(format_compact_tokens(None), "0")
        self.assertEqual(format_compact_tokens("invalid"), "0")


if __name__ == "__main__":
    unittest.main()
