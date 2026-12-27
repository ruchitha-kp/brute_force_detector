import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from database import get_conn

def make_charts():
    c = get_conn()
    df = pd.read_sql_query("SELECT * FROM login_attempts", c); c.close()
    if df.empty: return
    df["timestamp"] = pd.to_datetime(df["timestamp"])

    df.groupby([df.timestamp.dt.floor("h"), "success"]).size().unstack(fill_value=0)\
      .plot(kind="bar", figsize=(8,4), title="Logins per hour (0=fail, 1=success)")
    plt.tight_layout(); plt.savefig("static/hourly.png"); plt.close()

    df[df.success==0]["ip"].value_counts().head(10)\
      .plot(kind="barh", figsize=(8,4), title="Top IPs by failed logins")
    plt.tight_layout(); plt.savefig("static/top_ips.png"); plt.close()