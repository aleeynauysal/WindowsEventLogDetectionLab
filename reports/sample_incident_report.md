# Guvenlik Olay Raporu

**Rapor tarihi:** 2026-12-07 17:01
**Analiz edilen kayit araligi:** 2026-12-01 02:14:05 - 2026-12-05 23:12:40
**Toplam kayit sayisi:** 30
**Uretilen alarm sayisi:** 6

## Ozet

| Onem | Alarm sayisi |
|---|---|
| KRITIK | 1 |
| YUKSEK | 2 |
| ORTA | 3 |

## Alarm Detaylari

### 1. [KRITIK] WEL-003 - Successful Logon After Repeated Failures From the Same Source

- **Ozet:** 185.220.101.45 adresi 12 basarisiz denemenin ardindan 'admin' hesabiyla basarili giris yapti.
- **Ilk gorulme:** 2026-12-01 02:14:05
- **Son gorulme:** 2026-12-01 02:31:10
- **Olay sayisi:** 13
- **Kaynak IP:** 185.220.101.45
- **Etkilenen makine:** SRV-DC-01

**MITRE ATT&CK eslestirmesi:**

| Teknik | Ad | Taktik |
|---|---|---|
| [T1110](https://attack.mitre.org/techniques/T1110/) | Brute Force | Credential Access |
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | Initial Access / Persistence / Privilege Escalation / Defense Evasion |

**Onerilen aksiyonlar:**

**Triyaj sorulari:**

- Basarili giris gercekten saldirgan IP'sinden mi geldi?
- Giristen sonra hesap neler yapti (yeni process, yetki yukseltme, dosya erisimi)?
- Ayni hesap baska makinelere de giris yapti mi (yanal hareket)?

**Analist karari (doldurulacak):**

- [ ] True positive: gercek saldiri, L2'ye yukselt
- [ ] Yetkili / beklenen aktivite: kapat, gerekceyi yaz
- [ ] False positive: kural ayarlama onerisi yaz
- Gerekce ve notlar:

- ACIL: Basarili giris yapilan hesabi hemen devre disi birak ve parolasini sifirla.
- Hesabin giris sonrasi yaptigi islemleri incele (yeni process, yetki degisikligi, dosya erisimi).
- Etkilenen makinede yetkisiz degisiklik veya kalicilik (persistence) belirtisi ara.
- Olayi L2/L3 ekibine yukselt (escalate).

### 2. [YUKSEK] WEL-001 - Brute Force - Multiple Failed Logons for a Single Account

- **Ozet:** 'admin' hesabina 5 dakika icinde 12 basarisiz giris denemesi yapildi.
- **Ilk gorulme:** 2026-12-01 02:14:05
- **Son gorulme:** 2026-12-01 02:17:30
- **Olay sayisi:** 12
- **Kaynak IP:** 185.220.101.45
- **Etkilenen makine:** SRV-DC-01

**MITRE ATT&CK eslestirmesi:**

| Teknik | Ad | Taktik |
|---|---|---|
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Brute Force: Password Guessing | Credential Access |

**Onerilen aksiyonlar:**

**Triyaj sorulari:**

- Hedef hesap gercek ve aktif bir hesap mi (admin, servis hesabi)?
- Denemeler tek bir kaynaktan mi, birden fazla kaynaktan mi geldi?
- Deneme sirasinda hesap kilitlendi mi (4740)?

**Analist karari (doldurulacak):**

- [ ] True positive: gercek saldiri, L2'ye yukselt
- [ ] Yetkili / beklenen aktivite: kapat, gerekceyi yaz
- [ ] False positive: kural ayarlama onerisi yaz
- Gerekce ve notlar:

- Hedef hesabin parolasini sifirla ve kullaniciyla dogrula.
- Kaynak IP adresini guvenlik duvarinda engellemeyi degerlendir.
- Hesabin disaridan erisime gercekten acik olmasi gerekip gerekmedigini kontrol et.

### 3. [YUKSEK] WEL-002 - Password Spraying - One Source Trying Many Accounts

- **Ozet:** 203.0.113.77 adresi 10 dakika icinde 5 farkli hesabi denedi.
- **Ilk gorulme:** 2026-12-01 03:40:10
- **Son gorulme:** 2026-12-01 03:40:42
- **Olay sayisi:** 5
- **Kaynak IP:** 203.0.113.77
- **Etkilenen makine:** SRV-DC-01

**MITRE ATT&CK eslestirmesi:**

| Teknik | Ad | Taktik |
|---|---|---|
| [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Brute Force: Password Spraying | Credential Access |

**Onerilen aksiyonlar:**

**Triyaj sorulari:**

- Kaynak IP dahili mi, harici mi? Bilinen bir tarayici veya uygulama mi?
- Denenen hesap adlari gercek hesaplarla eslesiyor mu (kullanici listesi sizmis olabilir)?
- Denenen hesaplardan herhangi birinde sonradan basarili giris var mi?

**Analist karari (doldurulacak):**

- [ ] True positive: gercek saldiri, L2'ye yukselt
- [ ] Yetkili / beklenen aktivite: kapat, gerekceyi yaz
- [ ] False positive: kural ayarlama onerisi yaz
- Gerekce ve notlar:

- Kaynak IP adresini engelle ve tehdit istihbarati kaynaklarinda sorgula.
- Denenen hesaplardan herhangi birinde basarili giris olup olmadigini kontrol et.
- Tum hesaplar icin cok faktorlu dogrulamayi (MFA) dogrula.

### 4. [ORTA] WEL-004 - Successful Logon Outside Business Hours

- **Ozet:** 'admin' hesabi 185.220.101.45 adresinden mesai disinda (2026-12-01 02:31) basarili giris yapti.
- **Ilk gorulme:** 2026-12-01 02:31:10
- **Son gorulme:** 2026-12-01 02:31:10
- **Olay sayisi:** 1
- **Kaynak IP:** 185.220.101.45
- **Etkilenen makine:** SRV-DC-01

**MITRE ATT&CK eslestirmesi:**

| Teknik | Ad | Taktik |
|---|---|---|
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | Initial Access / Persistence / Privilege Escalation / Defense Evasion |

**Onerilen aksiyonlar:**

**Triyaj sorulari:**

- Kullanici o saatte calismasi gereken bir vardiyada veya nobette miydi?
- Giris yapilan IP ve makine kullanicinin olagan kullanimiyla uyumlu mu?
- Ayni hesapta o zaman diliminde baska olagandisi bir aktivite var mi?

**Analist karari (doldurulacak):**

- [ ] True positive: gercek saldiri, L2'ye yukselt
- [ ] Yetkili / beklenen aktivite: kapat, gerekceyi yaz
- [ ] False positive: kural ayarlama onerisi yaz
- Gerekce ve notlar:

- Kullanicidan girisi dogrulamasini iste (vardiya, nobet veya uzaktan calisma olabilir).
- Girisin geldigi IP adresinin kullanicinin normal konumuyla uyumlu olup olmadigini kontrol et.
- Giris sonrasi etkinligi incele; olagandisi bir sey yoksa olayi 'beklenen aktivite' olarak kapat.

### 5. [ORTA] WEL-004 - Successful Logon Outside Business Hours

- **Ozet:** 'ayse.yilmaz' hesabi 10.0.0.21 adresinden mesai disinda (2026-12-05 23:12) basarili giris yapti.
- **Ilk gorulme:** 2026-12-05 23:12:40
- **Son gorulme:** 2026-12-05 23:12:40
- **Olay sayisi:** 1
- **Kaynak IP:** 10.0.0.21
- **Etkilenen makine:** WS-FIN-01

**MITRE ATT&CK eslestirmesi:**

| Teknik | Ad | Taktik |
|---|---|---|
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | Initial Access / Persistence / Privilege Escalation / Defense Evasion |

**Onerilen aksiyonlar:**

**Triyaj sorulari:**

- Kullanici o saatte calismasi gereken bir vardiyada veya nobette miydi?
- Giris yapilan IP ve makine kullanicinin olagan kullanimiyla uyumlu mu?
- Ayni hesapta o zaman diliminde baska olagandisi bir aktivite var mi?

**Analist karari (doldurulacak):**

- [ ] True positive: gercek saldiri, L2'ye yukselt
- [ ] Yetkili / beklenen aktivite: kapat, gerekceyi yaz
- [ ] False positive: kural ayarlama onerisi yaz
- Gerekce ve notlar:

- Kullanicidan girisi dogrulamasini iste (vardiya, nobet veya uzaktan calisma olabilir).
- Girisin geldigi IP adresinin kullanicinin normal konumuyla uyumlu olup olmadigini kontrol et.
- Giris sonrasi etkinligi incele; olagandisi bir sey yoksa olayi 'beklenen aktivite' olarak kapat.

### 6. [ORTA] WEL-004 - Successful Logon Outside Business Hours

- **Ozet:** 'can.demir' hesabi 10.0.0.45 adresinden mesai disinda (2026-12-02 02:47) basarili giris yapti.
- **Ilk gorulme:** 2026-12-02 02:47:15
- **Son gorulme:** 2026-12-02 02:47:15
- **Olay sayisi:** 1
- **Kaynak IP:** 10.0.0.45
- **Etkilenen makine:** SRV-FILE-01

**MITRE ATT&CK eslestirmesi:**

| Teknik | Ad | Taktik |
|---|---|---|
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | Initial Access / Persistence / Privilege Escalation / Defense Evasion |

**Onerilen aksiyonlar:**

**Triyaj sorulari:**

- Kullanici o saatte calismasi gereken bir vardiyada veya nobette miydi?
- Giris yapilan IP ve makine kullanicinin olagan kullanimiyla uyumlu mu?
- Ayni hesapta o zaman diliminde baska olagandisi bir aktivite var mi?

**Analist karari (doldurulacak):**

- [ ] True positive: gercek saldiri, L2'ye yukselt
- [ ] Yetkili / beklenen aktivite: kapat, gerekceyi yaz
- [ ] False positive: kural ayarlama onerisi yaz
- Gerekce ve notlar:

- Kullanicidan girisi dogrulamasini iste (vardiya, nobet veya uzaktan calisma olabilir).
- Girisin geldigi IP adresinin kullanicinin normal konumuyla uyumlu olup olmadigini kontrol et.
- Giris sonrasi etkinligi incele; olagandisi bir sey yoksa olayi 'beklenen aktivite' olarak kapat.

---
*Bu rapor otomatik olarak uretilmistir. Alarmlar analist tarafindan dogrulanmalidir.*