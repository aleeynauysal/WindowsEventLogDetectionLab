from pathlib import Path

import pandas as pd

from src.detector import run_detections
from src.log_reader import read_logs

BASE_DIR = Path(__file__).parent.parent
RULES = BASE_DIR / "detections" / "failed_login.yml"
SAMPLE = BASE_DIR / "data" / "sample_logs.csv"

COLUMNS = [
    "TimeCreated", "EventID", "Computer", "TargetUserName",
    "IpAddress", "LogonType", "Status", "Description",
]


def make_df(rows):
    """Test icin kucuk bir log tablosu uretir."""
    df = pd.DataFrame(rows, columns=COLUMNS)
    df["TimeCreated"] = pd.to_datetime(df["TimeCreated"])
    return df.sort_values("TimeCreated").reset_index(drop=True)


def failed(time, user, ip):
    return [time, 4625, "PC-01", user, ip, 3, "0xC000006A", "Failed logon"]


def success(time, user, ip):
    return [time, 4624, "PC-01", user, ip, 3, "0x0", "Successful logon"]


def rule_ids(alerts):
    return [a["rule_id"] for a in alerts]


def test_sample_data_produces_expected_alerts():
    df = read_logs(SAMPLE)
    alerts = run_detections(df, RULES)
    assert rule_ids(alerts) == ["WEL-003", "WEL-001", "WEL-002", "WEL-004", "WEL-004", "WEL-004"]


def test_alerts_sorted_by_severity():
    df = read_logs(SAMPLE)
    alerts = run_detections(df, RULES)
    assert alerts[0]["severity"] == "critical"


def test_brute_force_detected():
    rows = [failed(f"2026-12-01 10:00:{i:02d}", "admin", "1.2.3.4") for i in range(10)]
    alerts = run_detections(make_df(rows), RULES)
    assert "WEL-001" in rule_ids(alerts)


def test_below_threshold_is_not_brute_force():
    rows = [failed(f"2026-12-01 10:00:{i:02d}", "admin", "1.2.3.4") for i in range(9)]
    alerts = run_detections(make_df(rows), RULES)
    assert "WEL-001" not in rule_ids(alerts)


def test_slow_attempts_outside_window_not_detected():
    # 10 deneme ama her biri 10 dakika arayla: 5 dakikalik pencereye sigmaz
    rows = [
        failed(f"2026-12-01 {10 + i // 6:02d}:{(i % 6) * 10:02d}:00", "admin", "1.2.3.4")
        for i in range(10)
    ]
    alerts = run_detections(make_df(rows), RULES)
    assert "WEL-001" not in rule_ids(alerts)


def test_password_spraying_detected():
    users = ["a", "b", "c", "d", "e"]
    rows = [failed(f"2026-12-01 10:00:{i:02d}", u, "9.9.9.9") for i, u in enumerate(users)]
    alerts = run_detections(make_df(rows), RULES)
    assert "WEL-002" in rule_ids(alerts)


def test_four_accounts_not_password_spraying():
    users = ["a", "b", "c", "d"]
    rows = [failed(f"2026-12-01 10:00:{i:02d}", u, "9.9.9.9") for i, u in enumerate(users)]
    alerts = run_detections(make_df(rows), RULES)
    assert "WEL-002" not in rule_ids(alerts)


def test_success_after_failures_is_critical():
    rows = [failed(f"2026-12-01 10:00:{i:02d}", "admin", "5.5.5.5") for i in range(6)]
    rows.append(success("2026-12-01 10:10:00", "admin", "5.5.5.5"))
    alerts = run_detections(make_df(rows), RULES)
    assert "WEL-003" in rule_ids(alerts)
    wel3 = next(a for a in alerts if a["rule_id"] == "WEL-003")
    assert wel3["severity"] == "critical"


def test_success_from_different_ip_is_not_flagged():
    rows = [failed(f"2026-12-01 10:00:{i:02d}", "admin", "5.5.5.5") for i in range(6)]
    rows.append(success("2026-12-01 10:10:00", "admin", "6.6.6.6"))
    alerts = run_detections(make_df(rows), RULES)
    assert "WEL-003" not in rule_ids(alerts)


def test_benign_typo_produces_no_alert():
    rows = [
        failed("2026-12-01 09:10:31", "ayse.yilmaz", "10.0.0.21"),
        success("2026-12-01 09:10:48", "ayse.yilmaz", "10.0.0.21"),
    ]
    alerts = run_detections(make_df(rows), RULES)
    assert alerts == []


def test_alert_contains_mitre_techniques():
    df = read_logs(SAMPLE)
    alerts = run_detections(df, RULES)
    wel3 = next(a for a in alerts if a["rule_id"] == "WEL-003")
    assert "T1110" in wel3["techniques"]
    assert "T1078" in wel3["techniques"]

def test_slow_spraying_outside_window_not_detected():
    # 5 farkli hesap ama saatler arayla: 10 dakikalik pencereye sigmaz
    users = ["a", "b", "c", "d", "e"]
    rows = [failed(f"2026-12-01 {10 + i:02d}:00:00", u, "9.9.9.9") for i, u in enumerate(users)]
    alerts = run_detections(make_df(rows), RULES)
    assert "WEL-002" not in rule_ids(alerts)


def test_spraying_alert_covers_only_the_window():
    # Sabah 3 eski hesap, sonra kisa surede 5 yeni hesap
    old = [failed(f"2026-12-01 08:00:{i:02d}", u, "9.9.9.9") for i, u in enumerate(["x", "y", "z"])]
    new = [failed(f"2026-12-01 10:00:{i:02d}", u, "9.9.9.9") for i, u in enumerate(["a", "b", "c", "d", "e"])]
    alerts = run_detections(make_df(old + new), RULES)
    wel2 = next(a for a in alerts if a["rule_id"] == "WEL-002")
    assert wel2["event_count"] == 5

def test_alert_summary_uses_readable_window():
    df = read_logs(SAMPLE)
    alerts = run_detections(df, RULES)
    wel1 = next(a for a in alerts if a["rule_id"] == "WEL-001")
    assert "5 dakika" in wel1["summary"]
    assert "5min" not in wel1["summary"]

def test_off_hours_logon_detected():
    rows = [success("2026-12-02 03:00:00", "can", "10.0.0.5")]
    alerts = run_detections(make_df(rows), RULES)
    assert "WEL-004" in rule_ids(alerts)


def test_business_hours_logon_not_flagged():
    rows = [success("2026-12-02 10:00:00", "can", "10.0.0.5")]
    alerts = run_detections(make_df(rows), RULES)
    assert "WEL-004" not in rule_ids(alerts)


def test_weekend_logon_detected():
    # 2026-12-05 Cumartesi, saat 10:00 mesai saatinde ama hafta sonu
    rows = [success("2026-12-05 10:00:00", "can", "10.0.0.5")]
    alerts = run_detections(make_df(rows), RULES)
    assert "WEL-004" in rule_ids(alerts)


def test_failed_logon_off_hours_not_flagged_by_wel004():
    # WEL-004 sadece basarili girisle ilgilenir
    rows = [failed("2026-12-02 03:00:00", "can", "10.0.0.5")]
    alerts = run_detections(make_df(rows), RULES)
    assert "WEL-004" not in rule_ids(alerts)

def test_logs_without_any_failures_do_not_crash():
    rows = [success("2026-12-02 10:00:00", "can", "10.0.0.5")]
    alerts = run_detections(make_df(rows), RULES)
    assert alerts == []