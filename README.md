# Windows Event Log Detection Lab

Windows Security olay kayıtlarını (Event Log) analiz ederek başarısız giriş saldırılarını tespit eden, bulguları MITRE ATT&CK ile eşleştiren ve otomatik olay raporu üreten bir SOC L1 analist laboratuvar projesi.

> Bu projede kullanılan tüm veriler **tamamen sahte (sentetik)** verilerdir. Gerçek kullanıcı, IP veya şirket bilgisi içermez.

## Projenin amacı

SOC L1 analistinin günlük işinin küçük bir kopyası:

1. Windows güvenlik kayıtlarını oku
2. Başarısız girişleri analiz et
3. Şüpheli davranışı kurallarla tespit et
4. Bulguları MITRE ATT&CK tekniklerine eşle
5. Önceliklendirilmiş bir olay raporu üret

## Çalışma mantığı

```
Windows Security Logs (CSV)
        |
   log_reader.py      -> okuma, temizleme, doğrulama
        |
   log_analyzer.py    -> sayım ve zaman penceresi analizi
        |
   detector.py        -> Sigma tarzı YAML kurallarını uygular
        |
   mitre_mapping.py   -> teknik numarasını ad ve taktikle zenginleştirir
        |
   report_generator.py -> Markdown olay raporu

Her alarm için rapor; MITRE eşleştirmesi, önerilen aksiyonlar, triyaj soruları ve analistin dolduracağı bir karar bölümü içerir. Araç karar vermez, analistin kararını destekler.
```

## Tespit kuralları

| Kural | Ne yakalar? | MITRE | Önem |
|---|---|---|---|
| WEL-001 | Aynı hesaba 5 dakikada 10+ başarısız giriş | T1110.001 Password Guessing | High |
| WEL-002 | Tek IP'den 10 dakikada 5+ farklı hesaba deneme | T1110.003 Password Spraying | High |
| WEL-003 | Çok sayıda başarısız denemenin ardından aynı IP'den başarılı giriş | T1110, T1078 Valid Accounts | Critical |
| WEL-004 | Mesai saati dışında veya hafta sonu başarılı giriş | T1078 Valid Accounts | Medium |

Kurallar `detections/failed_login.yml` dosyasında tutulur. Eşikleri değiştirmek için kodu değil bu dosyayı düzenlemek yeterlidir.

### Sigma hakkında not

`logsource`, `detection`, `level`, `tags` ve `falsepositives` alanları standart Sigma yapısını izler. `threshold` ve `sequence` blokları ise bu projeye özel eklemelerdir (Sigma'nın korelasyon kuralı mantığından esinlenmiştir). Standart Sigma tek bir olayı eşleştirmek için tasarlanmıştır. Kural kimlikleri okunabilirlik için `WEL-001` biçimindedir.

## Kullanılan Event ID'ler

| Event ID | Anlamı |
|---|---|
| 4624 | Başarılı giriş |
| 4625 | Başarısız giriş |
| 4740 | Hesap kilitlenmesi |

## Kurulum

```powershell
git clone https://github.com/aleeynauysal/WindowsEventLogDetectionLab.git
cd WindowsEventLogDetectionLab
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Çalıştırma

```powershell
python main.py
```

Rapor `reports/` klasörüne zaman damgalı bir Markdown dosyası olarak kaydedilir. Örnek bir çıktı için [`reports/sample_incident_report.md`](reports/sample_incident_report.md) dosyasına bakın.

## Testler

```powershell
python -m pytest -v
```

23 test; eşik sınırlarını, zaman penceresini, yanlış alarm (false positive) durumlarını ve bozuk veri işlemeyi kapsar.

## Örnek senaryolar

Veri setindeki üç senaryo:

- **Brute force:** Tek IP, gece saatlerinde `admin` hesabına 12 başarısız deneme, hesap kilitlenmesi, ardından başarılı giriş
- **Password spraying:** Tek IP'den 5 farklı hesaba birer deneme (hesap bazlı eşiklere takılmaz)
- **Zararsız gürültü:** Kullanıcıların tek seferlik parola yazım hataları (alarm üretmemeli)
- **Mesai dışı giriş:** Gece 02:47'de ve hafta sonu yapılan başarılı girişler (WEL-004, doğrulama gerektirir)

## Sınırlılıklar ve geliştirme fikirleri

- Eşikler (10 deneme, 5 hesap, pencere süreleri, mesai saatleri) örnek veriye göre seçilmiştir. Gerçek ortamda ağ ve kullanıcı davranışına göre ayarlanmalıdır.
- Beklenen tarih formatı `YYYY-MM-DD HH:MM:SS` biçimidir.
- Gerçek `.evtx` dosyaları doğrudan okunmaz, CSV dışa aktarımı gerekir.
- Geliştirme fikirleri: `.evtx` okuma, IP itibar sorgusu (threat intelligence), mesai dışı giriş tespiti, olağandışı LogonType analizi, HTML rapor çıktısı.

## Kullanılan teknolojiler

Python, Pandas, PyYAML, pytest, Sigma tarzı kurallar, MITRE ATT&CK, Git/GitHub
