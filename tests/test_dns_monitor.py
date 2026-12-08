import unittest

from dns_monitor import _make_findings, normalize_domain


class NormalizeDomainTests(unittest.TestCase):
    def test_plain_domain(self):
        self.assertEqual(normalize_domain("Example.COM"), "example.com")

    def test_url_input(self):
        self.assertEqual(normalize_domain("https://www.example.com/path?q=1"), "www.example.com")

    def test_trailing_dot(self):
        self.assertEqual(normalize_domain("example.com."), "example.com")

    def test_rejects_ip(self):
        with self.assertRaises(ValueError):
            normalize_domain("192.0.2.10")

    def test_rejects_credentials(self):
        with self.assertRaises(ValueError):
            normalize_domain("https://user:pass@example.com")

    def test_rejects_single_label(self):
        with self.assertRaises(ValueError):
            normalize_domain("localhost")


class FindingTests(unittest.TestCase):
    def test_punycode_flag(self):
        records = {kind: {"records": [], "state": "No answer"} for kind in ("A", "AAAA", "MX", "NS", "TXT", "CAA", "DMARC")}
        findings = _make_findings("xn--bcher-kva.example", records)
        self.assertTrue(any("Punycode" in item["detail"] for item in findings))

    def test_spf_and_dmarc_presence(self):
        records = {kind: {"records": [], "state": "No answer"} for kind in ("A", "AAAA", "MX", "NS", "TXT", "CAA", "DMARC")}
        records["MX"]["records"] = ["10 mail.example.com."]
        records["TXT"]["records"] = ['"v=spf1 -all"']
        records["DMARC"]["records"] = ['"v=DMARC1; p=none"']
        findings = _make_findings("example.com", records)
        titles = [item["title"] for item in findings]
        self.assertNotIn("SPF record not detected", titles)
        self.assertNotIn("DMARC record not detected", titles)


if __name__ == "__main__":
    unittest.main()
