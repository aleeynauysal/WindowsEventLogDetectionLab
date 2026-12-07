import pytest

from src.log_reader import read_logs


def test_missing_file_raises_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        read_logs(tmp_path / "yok.csv")


def test_missing_columns_raises_error(tmp_path):
    bad = tmp_path / "bad.csv"
    bad.write_text("TimeCreated,EventID\n2026-12-01 10:00:00,4625\n", encoding="utf-8")
    with pytest.raises(ValueError):
        read_logs(bad)


def test_invalid_dates_are_dropped(tmp_path):
    csv = tmp_path / "logs.csv"
    csv.write_text(
        "TimeCreated,EventID,Computer,TargetUserName,IpAddress,LogonType,Status,Description\n"
        "gecersiz-tarih,4625,PC,admin,1.1.1.1,3,0x1,x\n"
        "2026-12-01 10:00:00,4625,PC,Admin ,1.1.1.1,3,0x1,x\n",
        encoding="utf-8",
    )
    df = read_logs(csv)
    assert len(df) == 1
    assert df.iloc[0]["TargetUserName"] == "admin"