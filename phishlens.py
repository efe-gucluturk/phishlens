#!/usr/bin/env python3
"""phishlens - .eml dosyasında oltalama (phishing) belirtilerini çevrimdışı arar.

Sadece standart kütüphane kullanır. Ağ isteği yapmaz, linkleri açmaz,
ekleri çalıştırmaz. Yalnızca dosyayı okur ve rapor üretir.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

MAX_BYTES = 10 * 1024 * 1024  # 10 MB üstü dosyayı reddet

DANGEROUS_EXT = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".js", ".jse", ".vbs", ".vbe",
    ".ps1", ".msi", ".jar", ".lnk", ".iso", ".img", ".hta", ".docm",
    ".xlsm", ".pptm", ".html", ".htm", ".svg",
}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".gz"}
URGENCY = [
    "urgent", "immediately", "verify your account", "suspended", "password expires",
    "confirm your identity", "unusual activity", "act now", "final notice",
    "acil", "hesabınız askıya", "hesabiniz askiya", "şifreniz", "sifreniz",
    "doğrulayın", "dogrulayin", "son uyarı", "son uyari", "hemen tıklayın",
]
URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.I)
CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rb.gy"}


def clean(text: object, limit: int = 200) -> str:
    """Terminal kaçış/kontrol karakterlerini temizle (log/terminal enjeksiyonu)."""
    s = CTRL_RE.sub("?", str(text))
    return s if len(s) <= limit else s[:limit] + "..."


def defang(url: str) -> str:
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


def reg_domain(host: str) -> str:
    """Basit kayıt alan adı: son iki etiket (ikinci seviye TLD'ler için son üç)."""
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "gov", "edu"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


@dataclass
class Finding:
    rule: str
    score: int
    detail: str


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)

    def add(self, rule: str, score: int, detail: str) -> None:
        self.findings.append(Finding(rule, score, clean(detail)))

    @property
    def score(self) -> int:
        return min(100, sum(f.score for f in self.findings))

    @property
    def verdict(self) -> str:
        s = self.score
        return "YÜKSEK RİSK" if s >= 60 else "ŞÜPHELİ" if s >= 25 else "DÜŞÜK RİSK"


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str]] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def _body_parts(msg: EmailMessage) -> tuple[str, str]:
    text, html = "", ""
    for part in msg.walk():
        if part.is_multipart() or part.get_filename():
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except Exception:
            continue
        if ctype == "text/plain":
            text += str(content)
        elif ctype == "text/html":
            html += str(content)
    return text, html


def _auth_results(msg: EmailMessage, rep: Report) -> None:
    joined = " ".join(str(h) for h in msg.get_all("Authentication-Results", [])).lower()
    if not joined:
        rep.add("auth-missing", 10, "Authentication-Results başlığı yok (SPF/DKIM/DMARC doğrulanamadı)")
        return
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}=(\w+)", joined)
        if not m:
            continue
        res = m.group(1)
        if res in {"fail", "softfail", "permerror", "temperror"}:
            rep.add(f"{mech}-{res}", 20 if res == "fail" else 12, f"{mech.upper()} sonucu: {res}")
        elif res == "none":
            rep.add(f"{mech}-none", 5, f"{mech.upper()} sonucu: none")


def _sender_checks(msg: EmailMessage, rep: Report) -> None:
    name, addr = parseaddr(str(msg.get("From", "")))
    from_dom = addr.rsplit("@", 1)[-1].lower() if "@" in addr else ""
    if "@" in name:
        rep.add("display-name-email", 20, f"Görünen ad e-posta adresi içeriyor: {name}")
    for hdr in ("Reply-To", "Return-Path"):
        raw = msg.get(hdr)
        if not raw:
            continue
        _, a = parseaddr(str(raw))
        d = a.rsplit("@", 1)[-1].lower() if "@" in a else ""
        if d and from_dom and reg_domain(d) != reg_domain(from_dom):
            rep.add(f"{hdr.lower()}-mismatch", 18, f"{hdr} alan adı ({d}) From alan adından ({from_dom}) farklı")
    if from_dom.startswith("xn--") or ".xn--" in from_dom:
        rep.add("punycode-sender", 15, f"Gönderen alan adı punycode: {from_dom}")


def _url_checks(url: str, text: str, rep: Report) -> None:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        rep.add("bad-url", 8, f"Ayrıştırılamayan URL: {defang(url)}")
        return
    if IP_RE.match(host):
        rep.add("ip-url", 20, f"Linkte IP adresi var: {defang(url)}")
    if parts.username is not None:
        rep.add("userinfo-url", 20, f"Linkte '@' ile kullanıcı bilgisi var: {defang(url)}")
    if "xn--" in host:
        rep.add("punycode-url", 15, f"Linkte punycode alan adı: {defang(host)}")
    if host in SHORTENERS:
        rep.add("shortener", 8, f"Kısaltılmış link: {defang(url)}")
    if parts.scheme == "http":
        rep.add("plain-http", 5, f"Şifrelenmemiş (http) link: {defang(url)}")
    # link metni başka bir alan adı gösteriyor mu?
    shown = URL_RE.search(text) or re.search(r"\b([a-z0-9-]+\.)+[a-z]{2,}\b", text, re.I)
    if shown and host:
        s = shown.group(0)
        s_host = (urlsplit(s).hostname or s).lower() if s.startswith("http") else s.lower()
        if reg_domain(s_host) != reg_domain(host):
            rep.add("link-text-mismatch", 25, f"Link metni {defang(s)} ama gerçek hedef {defang(host)}")


def analyze_message(msg: EmailMessage) -> Report:
    rep = Report()
    _auth_results(msg, rep)
    _sender_checks(msg, rep)
    text, html = _body_parts(msg)

    seen: set[str] = set()
    parser = _LinkParser()
    try:
        parser.feed(html)
    except Exception:
        rep.add("html-parse", 5, "HTML gövde ayrıştırılamadı")
    for href, label in parser.links:
        if href.lower().startswith(("http://", "https://")):
            _url_checks(href, label, rep)
            seen.add(href)
    for u in URL_RE.findall(text + " " + html):
        u = u.rstrip(".,;")
        if u not in seen:
            _url_checks(u, "", rep)
            seen.add(u)
    rep.urls = sorted(defang(u) for u in seen)[:50]

    low = (str(msg.get("Subject", "")) + " " + text + " " + re.sub(r"<[^>]+>", " ", html)).lower()
    neg = re.sub(r"\b\w+\s+(değil|degil|yok|gerekmiyor)\b", " ", low)  # 'acil değil' gibi olumsuzlamalar aciliyet sayılmaz
    hits = [w for w in URGENCY if w in neg]
    if hits:
        rep.add("urgency", min(15, 5 * len(hits)), "Aciliyet/korku dili: " + ", ".join(hits[:5]))

    for part in msg.walk():
        fn = part.get_filename()
        if not fn:
            continue
        lower = fn.lower()
        ext = Path(lower).suffix
        if len(Path(lower).suffixes) >= 2 and ext in DANGEROUS_EXT | ARCHIVE_EXT:
            rep.add("double-extension", 25, f"Çift uzantılı ek: {fn}")
        elif ext in DANGEROUS_EXT:
            rep.add("dangerous-attachment", 30, f"Tehlikeli ek türü: {fn}")
        elif ext in ARCHIVE_EXT:
            rep.add("archive-attachment", 8, f"Arşiv eki: {fn}")
    return rep


def analyze_file(path: Path) -> Report:
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(f"Dosya çok büyük (>{MAX_BYTES} bayt)")
    with path.open("rb") as fh:
        msg = BytesParser(policy=policy.default).parse(fh)
    return analyze_message(msg)  # type: ignore[arg-type]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Çevrimdışı .eml oltalama analizcisi")
    ap.add_argument("eml", type=Path, help="analiz edilecek .eml dosyası")
    ap.add_argument("--json", action="store_true", help="JSON çıktı ver")
    args = ap.parse_args(argv)
    try:
        rep = analyze_file(args.eml)
    except (OSError, ValueError) as exc:
        print(f"Hata: {clean(exc)}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({
            "score": rep.score, "verdict": rep.verdict, "urls": rep.urls,
            "findings": [f.__dict__ for f in rep.findings],
        }, ensure_ascii=False, indent=2))
    else:
        print(f"Sonuç: {rep.verdict} (puan {rep.score}/100)")
        for f in sorted(rep.findings, key=lambda x: -x.score):
            print(f"  [+{f.score:>2}] {f.rule}: {f.detail}")
        if rep.urls:
            print("Linkler (defanged):")
            for u in rep.urls:
                print("  " + clean(u))
    return 1 if rep.score >= 25 else 0


if __name__ == "__main__":
    sys.exit(main())
