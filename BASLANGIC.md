# Başlangıç Rehberi (Türkçe) - Hibrit Sürüm

## Hibrit mantık nasıl çalışır?
1. Groq dolarsa -> Gemini'ye geçer
2. Gemini de dolarsa -> OpenRouter'a geçer
3. O da dolarsa -> Cloudflare'a geçer
4. Hepsi dolarsa -> Sadece temel (kural) analizi yapar, yine de yorum atar

Yani AI hiç çalışmasa bile araç işe yarar. :D

## 1. GitHub'da repo aç
- github.com -> New repository -> Ad: `pr-risk-analyzer` -> Public -> Create

## 2. Dosyaları yükle
Bu klasördeki dosyaları repoya pushla:
- README.md, action.yml, requirements.txt
- src/analyzer.py, src/ai_client.py

```bash
git init
git add .
git commit -m "v1.0: Hybrid PR Risk Analyzer"
git branch -M main
git remote add origin https://github.com/huseyindeger-dev/pr-risk-analyzer.git
git push -u origin main
```

## 3. Ücretsiz keyleri al (hepsi kart istemez)
- Groq: console.groq.com -> API Keys
- Gemini: aistudio.google.com -> Get API key
- OpenRouter: openrouter.ai -> Keys (free modeller için)
- Cloudflare: dash.cloudflare.com -> Workers AI (opsiyonel, account id gerekir)

Hepsini almak zorunda değilsin. En az 1 tane alman yeterli, diğerleri yedek olur.

## 4. Kendi reponda test et
`.github/workflows/pr-risk.yml` ekle (README'deki örnek gibi),
Settings -> Secrets'a keyleri gir, bir PR aç ve yorumu gör.

## 5. Sonraki adımlar
- v1.1, v1.2 release'leri çıkar
- Issue/PR cevapla (aktif bakım kanıtı)
- Kullanıcı topla -> Codex for Open Source başvurusu
