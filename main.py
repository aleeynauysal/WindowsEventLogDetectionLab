from pathlib import Path

from src.log_reader import read_logs
from src.detector import run_detections
from src.report_generator import generate_report, save_report

BASE_DIR = Path(__file__).parent


def main():
    df = read_logs(BASE_DIR / "data" / "sample_logs.csv")
    alerts = run_detections(df, BASE_DIR / "detections" / "failed_login.yml")

    print(f"Toplam {len(alerts)} alarm uretildi.")
    for alert in alerts:
        print(f"  [{alert['severity'].upper()}] {alert['rule_id']} - {alert['summary']}")

    report = generate_report(df, alerts)
    report_path = save_report(report, BASE_DIR / "reports")
    print(f"\nRapor kaydedildi: {report_path}")


if __name__ == "__main__":
    main()