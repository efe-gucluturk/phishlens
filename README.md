# phishlens

`.eml` dosyasında oltalama (phishing) belirtilerini **çevrimdışı** arayan küçük bir analiz aracı.
Sadece Python standart kütüphanesi kullanır. API anahtarı, ağ isteği ve harici servis yoktur;
linkleri açmaz, ekleri çalıştırmaz.

## Kullanım

```
python phishlens.py samples/sahte-banka.eml
python phishlens.py mail.eml --json
```

Çıkış kodu: `0` düşük risk, `1` şüpheli/yüksek risk, `2` hata.

## Kontroller

- SPF / DKIM / DMARC sonuçları (`Authentication-Results`)
- Görünen adda e-posta adresi, Reply-To / Return-Path alan adı uyuşmazlığı, punycode gönderen
- Link metni ile gerçek hedef farklı mı, IP'li link, `@` ile kullanıcı bilgisi, punycode, kısaltıcı, http
- Tehlikeli ek türleri, çift uzantı (`fatura.pdf.exe`), arşiv ekleri
- Türkçe/İngilizce aciliyet ve korku dili

## Güvenlik notları

- Linkler çıktıda *defang* edilir (`hxxp://...[.]...`), yanlışlıkla tıklanmaz.
- Çıktıdaki kontrol/yön değiştirme karakterleri temizlenir (terminal enjeksiyonu).
- 10 MB üstü dosyalar reddedilir.

## Sınırlar

Bu bir sezgisel (heuristic) araçtır; kesin karar vermez. Düşük puan "güvenli" demek değildir.
Başlıklar sahte olabilir; gerçek karar için gönderen altyapısı ve kurum politikasına bakın.

## Test

```
python -m unittest discover -s tests
```
