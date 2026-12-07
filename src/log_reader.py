from pathlib import Path

import pandas as pd

REQUIRED_COLUMNS = [
    "TimeCreated",
    "EventID",
    "Computer",
    "TargetUserName",
    "IpAddress",
    "LogonType",
    "Status",
    "Description",
]


def read_logs(file_path):
    """CSV formatindaki Windows olay kayitlarini okur ve temizlenmis DataFrame dondurur."""
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Log dosyasi bulunamadi: {path}")

    df = pd.read_csv(path)

    # 1. Beklenen sutunlar var mi?
    missing = [col for col in REQUIRED_COLUMNS if col not in df.columns]
    if missing:
        raise ValueError(f"Eksik sutunlar: {missing}")

    # 2. Zaman sutununu gercek tarih tipine cevir
    df["TimeCreated"] = pd.to_datetime(
        df["TimeCreated"], format="%Y-%m-%d %H:%M:%S", errors="coerce"
    )

    # 3. Gecersiz tarihli satirlari temizle ve uyar
    invalid_rows = df["TimeCreated"].isna().sum()
    if invalid_rows > 0:
        print(f"[UYARI] {invalid_rows} satirda gecersiz tarih var, bu satirlar atildi.")
        df = df.dropna(subset=["TimeCreated"])

    # 4. Kullanici adlarini normallestir (bosluk sil, kucuk harfe cevir)
    df["TargetUserName"] = df["TargetUserName"].astype(str).str.strip().str.lower()

    # 5. Zaman sirasina diz
    df = df.sort_values("TimeCreated").reset_index(drop=True)

    return df