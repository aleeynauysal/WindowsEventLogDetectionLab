MITRE_TECHNIQUES = {
    "T1110": {
        "name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Saldirgan, parola tahmin ederek veya deneyerek hesaplara erisim saglamaya calisir.",
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    "T1110.001": {
        "name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "description": "Saldirgan, tek bir hesap icin cok sayida parola dener.",
        "url": "https://attack.mitre.org/techniques/T1110/001/",
    },
    "T1110.003": {
        "name": "Brute Force: Password Spraying",
        "tactic": "Credential Access",
        "description": "Saldirgan, kilitlenmeyi onlemek icin cok sayida hesapta az sayida yaygin parola dener.",
        "url": "https://attack.mitre.org/techniques/T1110/003/",
    },
    "T1078": {
        "name": "Valid Accounts",
        "tactic": "Initial Access / Persistence / Privilege Escalation / Defense Evasion",
        "description": "Saldirgan, ele gecirdigi gecerli hesaplari kullanarak sisteme mesru kullanici gibi girer.",
        "url": "https://attack.mitre.org/techniques/T1078/",
    },
}


def describe_technique(technique_id):
    """Teknik numarasi icin ad, taktik ve aciklama dondurur. Bilinmiyorsa varsayilan deger verir."""
    return MITRE_TECHNIQUES.get(
        technique_id,
        {
            "name": "Bilinmeyen teknik",
            "tactic": "-",
            "description": "Bu teknik icin eslestirme tanimli degil.",
            "url": f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/",
        },
    )