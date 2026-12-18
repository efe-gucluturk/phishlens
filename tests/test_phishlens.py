import sys
import unittest
from email import policy
from email.parser import BytesParser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import phishlens as pl  # noqa: E402


def parse(raw: str):
    return pl.analyze_message(BytesParser(policy=policy.default).parsebytes(raw.encode()))


GOOD = """From: Ali <ali@example.com>
To: you@example.org
Subject: Toplanti notlari
Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass
Content-Type: text/plain

Merhaba, notlar ektedir. https://example.com/notes
"""

BAD = """From: "support@bank.com" <x@evil.test>
Reply-To: attacker@other.test
To: you@example.org
Subject: URGENT verify your account
Authentication-Results: mx; spf=fail; dkim=none; dmarc=fail
Content-Type: multipart/mixed; boundary=B

--B
Content-Type: text/html

<a href="http://203.0.113.9/login">https://bank.com/secure</a>
--B
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="fatura.pdf.exe"

x
--B--
"""


class Tests(unittest.TestCase):
    def rules(self, raw):
        return {f.rule for f in parse(raw).findings}

    def test_negated_urgency_not_flagged(self):
        raw = b"From: a@example.com\nTo: b@example.org\nSubject: Fatura\nContent-Type: text/plain\n\nFaturaniz hazir. Acil degil, ayin 25ine kadar odeyebilirsiniz.\n"
        r = pl.analyze_message(BytesParser(policy=policy.default).parsebytes(raw))
        self.assertFalse(any(f.rule == "urgency" for f in r.findings))

    def test_clean_mail_is_low_risk(self):
        r = parse(GOOD)
        self.assertEqual(r.verdict, "DÜŞÜK RİSK")

    def test_bad_mail_is_high_risk(self):
        r = parse(BAD)
        self.assertEqual(r.verdict, "YÜKSEK RİSK")
        self.assertEqual(r.score, min(100, r.score))

    def test_expected_rules(self):
        rules = self.rules(BAD)
        for want in ("spf-fail", "display-name-email", "reply-to-mismatch",
                     "ip-url", "link-text-mismatch", "double-extension", "urgency"):
            self.assertIn(want, rules)

    def test_urls_are_defanged(self):
        self.assertTrue(all(u.startswith("hxxp") for u in parse(BAD).urls))

    def test_userinfo_url(self):
        raw = GOOD.replace("https://example.com/notes", "https://bank.com@evil.test/x")
        self.assertIn("userinfo-url", self.rules(raw))

    def test_clean_strips_control_chars(self):
        self.assertNotIn("\x1b", pl.clean("a\x1b[31mb"))

    def test_reg_domain(self):
        self.assertEqual(pl.reg_domain("mail.example.co.uk"), "example.co.uk")
        self.assertEqual(pl.reg_domain("a.b.example.com"), "example.com")

    def test_size_limit(self):
        p = Path(__file__).parent / "big.eml"
        try:
            with p.open("wb") as fh:
                fh.truncate(pl.MAX_BYTES + 1)
            with self.assertRaises(ValueError):
                pl.analyze_file(p)
        finally:
            p.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
