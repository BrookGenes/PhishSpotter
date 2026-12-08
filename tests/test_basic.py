"""Quick checks. Run with:  python -m unittest discover tests"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from attacks import attack_three, https_trick  # noqa: E402
from features import extract_features, registered_domain  # noqa: E402


class TestFeatures(unittest.TestCase):
    def test_ip_host(self):
        self.assertEqual(extract_features("http://12.34.56.78/login")["has_ip_host"], 1)

    def test_at_symbol(self):
        self.assertEqual(extract_features("http://paypal.com@evil.xyz/x")["has_at_symbol"], 1)

    def test_fake_brand_vs_real_brand(self):
        self.assertEqual(extract_features("http://paypal.secure.evil.xyz/")["fake_brand"], 1)
        self.assertEqual(extract_features("https://www.paypal.com/signin")["fake_brand"], 0)

    def test_registered_domain(self):
        self.assertEqual(registered_domain("a.b.shop.com"), "shop.com")

    def test_bad_input_does_not_crash(self):
        self.assertEqual(len(extract_features("http://[bad")), 25)


class TestAttacks(unittest.TestCase):
    def test_https_trick(self):
        self.assertEqual(https_trick("http://a.com/x"), "https://a.com/x")

    def test_attack_three_removes_scary_words(self):
        out = attack_three("http://secure-login.evil.xyz/verify")
        self.assertTrue(out.startswith("https://"))
        self.assertNotIn("login", out)
        self.assertNotIn("verify", out)


if __name__ == "__main__":
    unittest.main()
