from flask import Flask, render_template, request, redirect, session, flash, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import re
from database import init_db, get_conn
import detector as d
import charts

app = Flask(__name__)
app.secret_key = "change-this-to-a-random-secret"
init_db()

def strong(pw):
    return (len(pw) >= 8 and re.search(r"[A-Z]", pw) and re.search(r"[a-z]", pw)
            and re.search(r"\d", pw) and re.search(r"[^\w]", pw))

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        u, p = request.form["username"], request.form["password"]
        if not strong(p):
            flash("Weak password: min 8 chars with upper, lower, digit, symbol.")
            return render_template("register.html")
        try:
            c = get_conn()
            c.execute("INSERT INTO users(username,password_hash) VALUES(?,?)",
                      (u, generate_password_hash(p)))
            c.commit(); c.close()
            return redirect("/")
        except Exception:
            flash("Username already exists.")
    return render_template("register.html")

@app.route("/", methods=["GET","POST"])
def login():
    if request.method == "POST":
        u, p, ip = request.form["username"], request.form["password"], request.remote_addr
        if d.is_ip_blocked(ip):
            flash("Your IP is temporarily blocked."); return render_template("login.html")
        c = get_conn()
        user = c.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        c.close()
        if user and user["locked_until"] and user["locked_until"] > d.fmt(datetime.now()):
            d.log_attempt(u, ip, False)
            flash("Account temporarily locked."); return render_template("login.html")
        if user and check_password_hash(user["password_hash"], p):
            d.log_attempt(u, ip, True)
            session["user"] = u
            return redirect("/dashboard")
        d.log_attempt(u, ip, False)
        d.evaluate_after_failure(u, ip)
        flash("Invalid credentials.")   # generic message avoids user enumeration
    return render_template("login.html")

@app.route("/dashboard")
def dashboard():
    if "user" not in session: return redirect("/")
    c = get_conn()
    history = c.execute("SELECT * FROM login_attempts ORDER BY id DESC LIMIT 50").fetchall()
    alerts = c.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 10").fetchall()
    blocked = c.execute("SELECT * FROM blocked_ips").fetchall()
    c.close()
    suspicious = d.ml_detect()
    charts.make_charts()
    return render_template("dashboard.html", history=history, alerts=alerts,
                           blocked=blocked, suspicious=suspicious.to_dict("records"))

@app.route("/api/alerts")           # polled by JavaScript for real-time alerts
def api_alerts():
    c = get_conn()
    rows = c.execute("SELECT message,severity,timestamp FROM alerts ORDER BY id DESC LIMIT 5").fetchall()
    c.close()
    return jsonify([dict(r) for r in rows])

@app.route("/logout")
def logout():
    session.clear(); return redirect("/")

if __name__ == "__main__":
    app.run(debug=True)