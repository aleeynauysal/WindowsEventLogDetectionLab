import pandas as pd

FAILED_LOGON = 4625


def get_failed_logons(df):
    """Sadece basarisiz giris olaylarini (4625) dondurur."""
    return df[df["EventID"] == FAILED_LOGON].copy()


def failed_by_ip(failed):
    """Her IP adresinden kac basarisiz giris geldigini sayar."""
    return (
        failed.groupby("IpAddress")
        .size()
        .sort_values(ascending=False)
        .rename("FailedCount")
        .reset_index()
    )


def failed_by_user(failed):
    """Her hesaba kac basarisiz giris yapildigini sayar."""
    return (
        failed.groupby("TargetUserName")
        .size()
        .sort_values(ascending=False)
        .rename("FailedCount")
        .reset_index()
    )


def max_failures_in_window(failed, group_col, window="5min"):
    """Her grup icin, herhangi bir kayan zaman penceresindeki en yuksek
    basarisiz giris sayisini hesaplar."""
    results = []

    for key, group in failed.groupby(group_col):
        series = group.sort_values("TimeCreated").set_index("TimeCreated")["EventID"]
        max_count = int(series.rolling(window).count().max())
        results.append({group_col: key, "MaxFailuresInWindow": max_count})

    return (
        pd.DataFrame(results)
        .sort_values("MaxFailuresInWindow", ascending=False)
        .reset_index(drop=True)
    )


def distinct_users_per_ip(failed):
    """Her IP'nin kac FARKLI hesabi denedigini sayar (password spraying izi)."""
    return (
        failed.groupby("IpAddress")["TargetUserName"]
        .nunique()
        .sort_values(ascending=False)
        .rename("DistinctUsers")
        .reset_index()
    )