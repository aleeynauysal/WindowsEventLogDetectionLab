from pathlib import Path

from src.detector import run_detections
from src.log_reader import read_logs
from src.report_generator import generate_report

BASE_DIR = Path(__file__).parent.parent
RULES = BASE_DIR / "detections" / "failed_login.yml"
SAMPLE = BASE_DIR / "data" / "sample_logs.csv"


def test_report_has_triage_and_decision_sections_for_every_alert():
    df = read_logs(SAMPLE)
    alerts = run_detections(df, RULES)
    report = generate_report(df, alerts)
    assert report.count("**Triyaj sorulari:**") == len(alerts)
    assert report.count("**Analist karari (doldurulacak):**") == len(alerts)