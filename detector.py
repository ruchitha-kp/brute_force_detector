from datetime import datetime, timedelta
import pandas as pd
from sklearn.ensemble import IsolationForest
from database import get_conn

MAX_FAILS = 5          # lockout threshold
WINDOW_MIN = 10        # observation window
LOCK_MIN = 15          # lockout duration

def now(): return datetime.now()
def fmt(d): return d.strftime("%Y-%m-%d %H:%M:%S")

def log_attempt(username, ip, success):
    c = get_conn()
    c.execute("INSERT INTO login_attempts(username,ip,success,timestamp) VALUES(?,?,?,?)",
              (username, ip, int(success), fmt(now())))
    c.commit(); c.close()

def add_alert(msg, severity="HIGH"):
    c = get_conn()
    c.execute("INSERT INTO alerts(message,severity,timestamp) VALUES(?,?,?)",
              (msg, severity, fmt(now())))
    c.commit(); c.close()

def recent_fails(column, value):
    since = fmt(now() - timedelta(minutes=WINDOW_MIN))
    c = get_conn()
    n = c.execute(f"SELECT COUNT(*) FROM login_attempts WHERE {column}=? AND success=0 AND timestamp>=?",
                  (value, since)).fetchone()[0]
    c.close(); return n

def is_ip_blocked(ip):
    c = get_conn()
    r = c.execute("SELECT blocked_until FROM blocked_ips WHERE ip=?", (ip,)).fetchone()
    c.close()
    return bool(r and r["blocked_until"] > fmt(now()))

def block_ip(ip, reason):
    c = get_conn()
    c.execute("INSERT OR REPLACE INTO blocked_ips VALUES(?,?,?)",
              (ip, fmt(now() + timedelta(minutes=LOCK_MIN)), reason))
    c.commit(); c.close()

def lock_user(username):
    c = get_conn()
    c.execute("UPDATE users SET locked_until=? WHERE username=?",
              (fmt(now() + timedelta(minutes=LOCK_MIN)), username))
    c.commit(); c.close()

def evaluate_after_failure(username, ip):
    if recent_fails("ip", ip) >= MAX_FAILS:
        block_ip(ip, "Too many failed logins")
        add_alert(f"IP {ip} blocked: {MAX_FAILS}+ failed logins in {WINDOW_MIN} min")
    if recent_fails("username", username) >= MAX_FAILS:
        lock_user(username)
        add_alert(f"Account '{username}' locked after repeated failures")

def ml_detect():
    """Flag IPs with abnormal behaviour using Isolation Forest."""
    c = get_conn()
    df = pd.read_sql_query("SELECT * FROM login_attempts", c); c.close()
    if df.empty: return pd.DataFrame()
    g = df.groupby("ip").agg(total=("id","count"),
                             fails=("success", lambda s: (s==0).sum()),
                             users=("username","nunique")).reset_index()
    g["fail_ratio"] = g["fails"]/g["total"]
    if len(g) < 5: return g[g.fail_ratio > 0.8]
    model = IsolationForest(contamination=0.1, random_state=42)
    g["anomaly"] = model.fit_predict(g[["total","fails","users","fail_ratio"]])
    return g[g.anomaly == -1]