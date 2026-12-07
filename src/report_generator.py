from datetime import datetime

from src.mitre_mapping import describe_technique

SEVERITY_LABELS = {
    "critical": "KRITIK",
    "high": "YUKSEK",
    "medium": "ORTA",
    "low": "DUSUK",
}

RECOMMENDATIONS = {
    "WEL-001": [
        "Hedef hesabin parolasini sifirla ve kullaniciyla dogrula.",
        "Kaynak IP adresini guvenlik duvarinda engellemeyi degerlendir.",
        "Hesabin disaridan erisime gercekten acik olmasi gerekip gerekmedigini kontrol et.",
    ],
    "WEL-002": [
        "Kaynak IP adresini engelle ve tehdit istihbarati kaynaklarinda sorgula.",
        "Denenen hesaplardan herhangi birinde basarili giris olup olmadigini kontrol et.",
        "Tum hesaplar icin cok faktorlu dogrulamayi (MFA) dogrula.",
    ],
    "WEL-003": [
        "ACIL: Basarili giris yapilan hesabi hemen devre disi birak ve parolasini sifirla.",
        "Hesabin giris sonrasi yaptigi islemleri incele (yeni process, yetki degisikligi, dosya erisimi).",
        "Etkilenen makinede yetkisiz degisiklik veya kalicilik (persistence) belirtisi ara.",
        "Olayi L2/L3 ekibine yukselt (escalate).",
    ],
    "WEL-004": [
    "Kullanicidan girisi dogrulamasini iste (vardiya, nobet veya uzaktan calisma olabilir).",
    "Girisin geldigi IP adresinin kullanicinin normal konumuyla uyumlu olup olmadigini kontrol et.",
    "Giris sonrasi etkinligi incele; olagandisi bir sey yoksa olayi 'beklenen aktivite' olarak kapat.",
    ],
}


def format_time(value):
    return value.strftime("%Y-%m-%d %H:%M:%S")


def generate_report(df, alerts):
    """Alarm listesinden Markdown formatinda bir olay raporu uretir."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    lines = []

    # Baslik ve genel ozet
    lines.append("# Guvenlik Olay Raporu")
    lines.append("")
    lines.append(f"**Rapor tarihi:** {now}")
    lines.append(
        f"**Analiz edilen kayit araligi:** {format_time(df['TimeCreated'].min())} - {format_time(df['TimeCreated'].max())}"
    )
    lines.append(f"**Toplam kayit sayisi:** {len(df)}")
    lines.append(f"**Uretilen alarm sayisi:** {len(alerts)}")
    lines.append("")

    # Onem derecesine gore dagilim
    lines.append("## Ozet")
    lines.append("")
    lines.append("| Onem | Alarm sayisi |")
    lines.append("|---|---|")
    for level, label in SEVERITY_LABELS.items():
        count = sum(1 for a in alerts if a["severity"] == level)
        if count:
            lines.append(f"| {label} | {count} |")
    lines.append("")

    # Her alarm icin ayrintili bolum
    lines.append("## Alarm Detaylari")
    lines.append("")

    for i, alert in enumerate(alerts, start=1):
        label = SEVERITY_LABELS[alert["severity"]]
        lines.append(f"### {i}. [{label}] {alert['rule_id']} - {alert['title']}")
        lines.append("")
        lines.append(f"- **Ozet:** {alert['summary']}")
        lines.append(f"- **Ilk gorulme:** {format_time(alert['first_seen'])}")
        lines.append(f"- **Son gorulme:** {format_time(alert['last_seen'])}")
        lines.append(f"- **Olay sayisi:** {alert['event_count']}")
        lines.append(f"- **Kaynak IP:** {', '.join(alert['source_ips'])}")
        lines.append(f"- **Etkilenen makine:** {', '.join(alert['computers'])}")
        lines.append("")

        lines.append("**MITRE ATT&CK eslestirmesi:**")
        lines.append("")
        lines.append("| Teknik | Ad | Taktik |")
        lines.append("|---|---|---|")
        for technique_id in alert["techniques"]:
            info = describe_technique(technique_id)
            lines.append(
                f"| [{technique_id}]({info['url']}) | {info['name']} | {info['tactic']} |"
            )
        lines.append("")

        lines.append("**Onerilen aksiyonlar:**")
        lines.append("")
        for step in RECOMMENDATIONS.get(alert["rule_id"], ["Manuel inceleme yap."]):
            lines.append(f"- {step}")
        lines.append("")

    lines.append("---")
    lines.append("*Bu rapor otomatik olarak uretilmistir. Alarmlar analist tarafindan dogrulanmalidir.*")

    return "\n".join(lines)


def save_report(content, output_dir):
    """Raporu zaman damgali bir dosya adiyla kaydeder ve dosya yolunu dondurur."""
    output_dir.mkdir(parents=True, exist_ok=True)
    filename = f"incident_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
    path = output_dir / filename
    path.write_text(content, encoding="utf-8")
    return path