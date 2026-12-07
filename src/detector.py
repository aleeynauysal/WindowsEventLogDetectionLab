import re

import pandas as pd
import yaml

from src.log_analyzer import (
    get_failed_logons,
    max_failures_in_window,
    max_distinct_users_in_window,
)

SUCCESSFUL_LOGON = 4624
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

def humanize_window(window):
    """'5min' gibi pencere ifadesini '5 dakika' seklinde okunakli hale getirir."""
    match = re.fullmatch(r"(\d+)\s*(min|h|s)", window)
    if not match:
        return window
    value, unit = match.groups()
    names = {"min": "dakika", "h": "saat", "s": "saniye"}
    return f"{value} {names[unit]}"

def load_rules(rules_path):
    """YAML dosyasindaki tum kurallari okur, id'ye gore sozluk dondurur."""
    with open(rules_path, encoding="utf-8") as f:
        rules = list(yaml.safe_load_all(f))
    return {rule["id"]: rule for rule in rules}


def build_alert(rule, entity, summary, events):
    """Bir kural eslesmesinden standart bir alarm kaydi uretir."""
    tags = rule.get("tags", [])
    techniques = [
        t.split(".", 1)[1].upper() for t in tags if re.match(r"attack\.t\d{4}", t)
    ]
    tactics = [
        t.split(".", 1)[1] for t in tags if not re.match(r"attack\.t\d{4}", t)
    ]

    return {
        "rule_id": rule["id"],
        "title": rule["title"],
        "severity": rule["level"],
        "tactics": tactics,
        "techniques": techniques,
        "entity": entity,
        "summary": summary,
        "event_count": len(events),
        "first_seen": events["TimeCreated"].min(),
        "last_seen": events["TimeCreated"].max(),
        "source_ips": sorted(events["IpAddress"].unique()),
        "computers": sorted(events["Computer"].unique()),
    }


def detect_brute_force(failed, rule):
    """WEL-001: ayni hesaba kisa surede cok sayida basarisiz giris."""
    t = rule["threshold"]
    stats = max_failures_in_window(failed, t["group_by"], t["timeframe"])
    hits = stats[stats["MaxFailuresInWindow"] >= t["count"]]

    alerts = []
    for _, row in hits.iterrows():
        user = row[t["group_by"]]
        events = failed[failed[t["group_by"]] == user]
        summary = (
            f"'{user}' hesabina {humanize_window(t['timeframe'])} icinde "
            f"{row['MaxFailuresInWindow']} basarisiz giris denemesi yapildi."
        )
        alerts.append(build_alert(rule, user, summary, events))
    return alerts


def detect_password_spraying(failed, rule):
    """WEL-002: tek IP'nin kisa surede cok sayida farkli hesabi denemesi."""
    t = rule["threshold"]
    stats = max_distinct_users_in_window(failed, t["timeframe"])
    hits = stats[stats["MaxDistinctUsersInWindow"] >= t["distinct_users"]]

    alerts = []
    for _, row in hits.iterrows():
        ip = row["IpAddress"]
        events = failed[
            (failed["IpAddress"] == ip)
            & (failed["TimeCreated"] >= row["WindowStart"])
            & (failed["TimeCreated"] <= row["WindowEnd"])
        ]
        summary = (
            f"{ip} adresi {humanize_window(t['timeframe'])} icinde "
            f"{row['MaxDistinctUsersInWindow']} farkli hesabi denedi."
        )
        alerts.append(build_alert(rule, ip, summary, events))
    return alerts


def detect_success_after_failures(df, failed, rule):
    """WEL-003: cok sayida basarisiz denemenin ardindan ayni IP'den basarili giris."""
    t = rule["sequence"]
    success = df[df["EventID"] == SUCCESSFUL_LOGON]

    alerts = []
    for ip, group in failed.groupby(t["group_by"]):
        if len(group) < t["min_failures"]:
            continue

        last_fail = group["TimeCreated"].max()
        window_end = last_fail + pd.Timedelta(t["success_within"])
        hits = success[
            (success[t["group_by"]] == ip)
            & (success["TimeCreated"] > last_fail)
            & (success["TimeCreated"] <= window_end)
        ]
        if hits.empty:
            continue

        user = hits.iloc[0]["TargetUserName"]
        summary = (
            f"{ip} adresi {len(group)} basarisiz denemenin ardindan "
            f"'{user}' hesabiyla basarili giris yapti."
        )
        alerts.append(build_alert(rule, ip, summary, pd.concat([group, hits])))
    return alerts

def detect_off_hours_logon(df, rule):
    """WEL-004: mesai saati disinda veya hafta sonu basarili giris."""
    b = rule["business_hours"]
    success = df[df["EventID"] == SUCCESSFUL_LOGON]

    hour = success["TimeCreated"].dt.hour
    weekday = success["TimeCreated"].dt.day_of_week
    off_hours = (hour < b["start"]) | (hour >= b["end"]) | weekday.isin(b["weekend_days"])
    hits = success[off_hours]

    alerts = []
    for (user, ip), events in hits.groupby(["TargetUserName", "IpAddress"]):
        first = events["TimeCreated"].min()
        summary = (
            f"'{user}' hesabi {ip} adresinden mesai disinda "
            f"({first.strftime('%Y-%m-%d %H:%M')}) basarili giris yapti."
        )
        alerts.append(build_alert(rule, user, summary, events))
    return alerts

def run_detections(df, rules_path):
    """Tum kurallari calistirir, alarmlari onem derecesine gore siralar."""
    rules = load_rules(rules_path)
    failed = get_failed_logons(df)

    alerts = []
    alerts += detect_brute_force(failed, rules["WEL-001"])
    alerts += detect_password_spraying(failed, rules["WEL-002"])
    alerts += detect_success_after_failures(df, failed, rules["WEL-003"])
    alerts += detect_off_hours_logon(df, rules["WEL-004"])

    alerts.sort(key=lambda a: SEVERITY_ORDER[a["severity"]])
    return alerts