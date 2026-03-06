"""
DNS Shield AI — Complete Flask Application
Single-file backend. Deploy to Render, Railway, Heroku, or any VPS.
"""

import os, sys, json, random, sqlite3, math, requests
from datetime import datetime, timedelta
from functools import wraps
from flask import (Flask, render_template, jsonify, request,
                   redirect, url_for, session, flash)

# ── App setup ──────────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dns-shield-secret-change-me-2024")

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "database", "dns.db")
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

# ═══════════════════════════════════════════════════════════════
# DATABASE
# ═══════════════════════════════════════════════════════════════

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    db = get_db()
    db.executescript("""
        CREATE TABLE IF NOT EXISTS dns_events (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            domain          TEXT NOT NULL,
            source_ip       TEXT,
            response_ip     TEXT,
            ttl             INTEGER DEFAULT 300,
            query_type      TEXT DEFAULT 'A',
            detection       TEXT DEFAULT 'clean',
            threat_type     TEXT,
            risk_score      REAL DEFAULT 0.0,
            ai_explanation  TEXT,
            ai_mitigation   TEXT,
            is_alert        INTEGER DEFAULT 0,
            ts              TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS blocked_ips (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            ip         TEXT UNIQUE NOT NULL,
            reason     TEXT,
            blocked_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS settings (
            key   TEXT PRIMARY KEY,
            value TEXT
        );
    """)
    # Default settings
    for k, v in [
        ("trusted_dns",    "8.8.8.8,1.1.1.1,208.67.222.222"),
        ("alert_threshold","0.6"),
        ("ai_model",       "openai/gpt-4o-mini"),
        ("openrouter_key", ""),
        ("auto_block",     "false"),
        ("retention_days", "30"),
    ]:
        db.execute("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)", (k, v))
    db.commit()

def seed_demo_data():
    db = get_db()
    if db.execute("SELECT COUNT(*) FROM dns_events").fetchone()[0] > 0:
        return
    DOMAINS = [
        "google.com","github.com","amazon.com","cloudflare.com","microsoft.com",
        "apple.com","netflix.com","twitter.com","reddit.com","youtube.com",
        "bank-secure-login.xyz","paypal-verify.tk","update-windows.ru",
        "free-crypto.io","login-paypal.cf","secure-bank.ml",
    ]
    LEGIT  = ["8.8.8.8","1.1.1.1","208.67.222.222","9.9.9.9"]
    MALICIOUS = ["185.220.101.5","45.33.32.156","198.199.68.72","165.227.83.20","172.67.200.5"]
    SOURCES = [f"192.168.{r}.{h}" for r in range(1,4) for h in range(10,30)]
    BAD_DOMAINS = {d for d in DOMAINS if any(d.endswith(x) for x in [".xyz",".tk",".ru",".io",".cf",".ml"])}
    TYPES = ["DNS Spoofing","Cache Poisoning","DNS Hijacking","DNS Amplification"]
    now = datetime.utcnow()
    rows = []
    for _ in range(250):
        domain = random.choice(DOMAINS)
        is_bad = random.random() < 0.15 or domain in BAD_DOMAINS
        resp_ip = random.choice(MALICIOUS) if is_bad else random.choice(LEGIT)
        ttl = random.randint(1,45) if is_bad else random.randint(300,3600)
        risk = round(random.uniform(0.68,0.99),2) if is_bad else round(random.uniform(0.0,0.22),2)
        ttype = random.choice(TYPES) if is_bad else None
        ts = (now - timedelta(minutes=random.randint(0,1440))).isoformat()
        expl = (f"Suspicious DNS response for {domain}. IP {resp_ip} flagged as malicious. "
                f"TTL={ttl}s indicates cache poisoning attempt.") if is_bad else None
        mit  = ("1. Block IP on firewall.\n2. Flush DNS cache.\n3. Enable DNSSEC.\n"
                "4. Notify users to re-authenticate.") if is_bad else None
        rows.append((domain, random.choice(SOURCES), resp_ip, ttl,
                     random.choice(["A","AAAA","MX","CNAME"]),
                     ttype or "clean", ttype, risk, expl, mit, 1 if is_bad else 0, ts))
    db.executemany("""INSERT INTO dns_events
        (domain,source_ip,response_ip,ttl,query_type,detection,threat_type,
         risk_score,ai_explanation,ai_mitigation,is_alert,ts)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""", rows)
    db.commit()

# ═══════════════════════════════════════════════════════════════
# AI ANALYSIS  (OpenRouter + rule-based fallback)
# ═══════════════════════════════════════════════════════════════

KNOWN_BAD = {"185.220.101.5","45.33.32.156","198.199.68.72","165.227.83.20","172.67.200.5"}
BAD_TLDS  = (".xyz",".tk",".ml",".ga",".cf",".ru",".pw",".cc",".top")

def rule_based_analysis(event):
    domain = event.get("domain","")
    resp   = event.get("response_ip","")
    ttl    = int(event.get("ttl", 300))
    base   = float(event.get("risk_score", 0.0))

    score = base
    if resp in KNOWN_BAD:           score = min(score+0.45, 1.0)
    if any(domain.endswith(t) for t in BAD_TLDS): score = min(score+0.25, 1.0)
    if ttl < 60:                    score = min(score+0.15, 1.0)

    if score >= 0.75:
        cls  = "DNS Spoofing"
        expl = (f"High-confidence spoofing detected for {domain}. "
                f"Response IP {resp} is on the threat blacklist. "
                f"TTL of {ttl}s strongly suggests active cache poisoning.")
        mit  = ("1. Block IP on firewall immediately.\n"
                "2. Flush DNS cache (ipconfig /flushdns or systemd-resolve --flush-caches).\n"
                "3. Enable DNSSEC on affected zones.\n"
                "4. Alert affected users to change credentials.\n"
                "5. Submit IOCs to threat intel platforms.")
    elif score >= 0.45:
        cls  = "Suspicious"
        expl = f"Suspicious DNS activity for {domain}. Multiple heuristic flags triggered."
        mit  = "Monitor closely. Enable DNSSEC and verify authoritative records."
    else:
        cls, expl, mit = "Benign", f"DNS query for {domain} appears legitimate.", "No action required."

    return {"threat_classification": cls, "risk_score": round(score,2),
            "explanation": expl, "mitigation": mit,
            "model_used": "rule-based-fallback", "ai_powered": False}

def ai_analyze(event):
    db  = get_db()
    key = db.execute("SELECT value FROM settings WHERE key='openrouter_key'").fetchone()
    model = db.execute("SELECT value FROM settings WHERE key='ai_model'").fetchone()
    api_key = (key["value"] if key else "") or os.environ.get("OPENROUTER_API_KEY","")

    if not api_key:
        return rule_based_analysis(event)

    model_id = (model["value"] if model else "openai/gpt-4o-mini")
    prompt = f"""Analyze this DNS event and determine if it indicates DNS spoofing or cache poisoning.

Domain: {event.get('domain')}
Source IP: {event.get('source_ip')}
Response IP: {event.get('response_ip')}
TTL: {event.get('ttl')}s
Query Type: {event.get('query_type')}
Heuristic Risk: {event.get('risk_score')}

Return ONLY valid JSON with keys:
threat_classification, risk_score (0.0-1.0), explanation, mitigation"""

    try:
        r = requests.post("https://openrouter.ai/api/v1/chat/completions",
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json",
                     "HTTP-Referer": "https://dns-shield-ai.app", "X-Title": "DNS Shield AI"},
            json={"model": model_id,
                  "messages": [{"role":"system","content":"You are a DNS security expert. Reply only with JSON."},
                                {"role":"user","content": prompt}],
                  "max_tokens": 500, "temperature": 0.2},
            timeout=15)
        r.raise_for_status()
        raw = r.json()["choices"][0]["message"]["content"].strip()
        raw = raw.replace("```json","").replace("```","").strip()
        result = json.loads(raw)
        result["model_used"] = model_id
        result["ai_powered"] = True
        return result
    except Exception:
        return rule_based_analysis(event)

# ═══════════════════════════════════════════════════════════════
# DETECTION ENGINE
# ═══════════════════════════════════════════════════════════════

_seen = {}   # domain -> list of IPs (in-memory per session)

def detect(domain, resp_ip, ttl, source_ip):
    score = 0.0
    if any(domain.endswith(t) for t in BAD_TLDS):  score += 0.20
    if resp_ip in KNOWN_BAD:                         score += 0.45
    if ttl < 60:                                     score += 0.15
    prev = _seen.get(domain, [])
    if prev and resp_ip not in prev:                 score += 0.30
    if len(set(prev)) >= 3:                          score += 0.20
    # Shannon entropy
    label = domain.split(".")[0]
    if label:
        n = len(label)
        freq = {c: label.count(c)/n for c in set(label)}
        entropy = -sum(p*math.log2(p) for p in freq.values())
        if entropy > 3.5:                            score += 0.15

    score = min(round(score, 2), 1.0)
    if domain not in _seen: _seen[domain] = []
    if resp_ip and resp_ip not in _seen[domain]:
        _seen[domain].append(resp_ip)

    if score >= 0.75 or resp_ip in KNOWN_BAD:
        ttype = "Cache Poisoning" if len(set(prev)) >= 2 else "DNS Spoofing"
    elif score >= 0.45:
        ttype = "Suspicious DNS Activity"
    else:
        ttype = None

    return score, ttype

def simulate_attack():
    BAD_DOMAINS = ["bank-secure-login.xyz","paypal-verify.tk","update-windows.ru",
                   "secure-bank.ml","login-paypal.cf","free-crypto.io",
                   "microsoft-update.xyz","verify-account.tk"]
    TYPES = ["DNS Spoofing","Cache Poisoning","DNS Hijacking"]
    domain  = random.choice(BAD_DOMAINS)
    src_ip  = f"192.168.{random.randint(1,5)}.{random.randint(2,254)}"
    resp_ip = random.choice(list(KNOWN_BAD))
    ttl     = random.randint(1,30)
    ttype   = random.choice(TYPES)
    risk    = round(random.uniform(0.75,0.99),2)
    expl_map = {
        "DNS Spoofing":    f"Forged DNS response for {domain} returning {resp_ip}.",
        "Cache Poisoning": f"Multiple conflicting responses for {domain} detected.",
        "DNS Hijacking":   f"Query for {domain} redirected to malicious resolver {resp_ip}.",
    }
    return {
        "domain": domain, "source_ip": src_ip, "response_ip": resp_ip,
        "ttl": ttl, "query_type": random.choice(["A","AAAA","MX"]),
        "detection": ttype, "threat_type": ttype, "risk_score": risk,
        "ai_explanation": expl_map[ttype],
        "ai_mitigation": ("1. Block IP immediately.\n2. Flush DNS cache.\n"
                          "3. Enable DNSSEC.\n4. Notify users."),
        "is_alert": 1, "ts": datetime.utcnow().isoformat(),
    }

# ═══════════════════════════════════════════════════════════════
# AUTH
# ═══════════════════════════════════════════════════════════════

def login_required(f):
    @wraps(f)
    def deco(*a, **kw):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return f(*a, **kw)
    return deco

ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "dns@secure2024")

# ═══════════════════════════════════════════════════════════════
# PAGE ROUTES
# ═══════════════════════════════════════════════════════════════

@app.route("/")
def index():
    return redirect(url_for("dashboard") if session.get("logged_in") else url_for("login"))

@app.route("/login", methods=["GET","POST"])
def login():
    error = None
    if request.method == "POST":
        if request.form["username"] == ADMIN_USER and request.form["password"] == ADMIN_PASS:
            session["logged_in"] = True
            session["username"]  = request.form["username"]
            return redirect(url_for("dashboard"))
        error = "Invalid credentials."
    return render_template("login.html", error=error)

@app.route("/logout")
def logout():
    session.clear(); return redirect(url_for("login"))

@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    total  = db.execute("SELECT COUNT(*) FROM dns_events").fetchone()[0]
    alerts = db.execute("SELECT COUNT(*) FROM dns_events WHERE is_alert=1").fetchone()[0]
    hour   = db.execute("SELECT COUNT(*) FROM dns_events WHERE ts > datetime('now','-1 hour')").fetchone()[0]
    avg_r  = db.execute("SELECT AVG(risk_score) FROM dns_events WHERE is_alert=1").fetchone()[0] or 0
    blkd   = db.execute("SELECT COUNT(*) FROM blocked_ips").fetchone()[0]
    recent = [dict(r) for r in db.execute(
        "SELECT * FROM dns_events WHERE is_alert=1 ORDER BY ts DESC LIMIT 8").fetchall()]
    stats  = {"total":total,"alerts":alerts,"hour":hour,
              "avg_risk":round(avg_r,2),"blocked":blkd,
              "threat_rate":round(alerts/total*100 if total else 0,1),
              "recent":recent}
    return render_template("dashboard.html", stats=stats)

@app.route("/monitor")
@login_required
def monitor():
    return render_template("monitor.html")

@app.route("/alerts")
@login_required
def alerts():
    db   = get_db()
    data = [dict(r) for r in db.execute(
        "SELECT * FROM dns_events WHERE is_alert=1 ORDER BY ts DESC LIMIT 100").fetchall()]
    return render_template("alerts.html", alerts=data)

@app.route("/logs")
@login_required
def logs():
    db   = get_db()
    page = request.args.get("page",1,type=int)
    per  = 30
    rows = [dict(r) for r in db.execute(
        "SELECT * FROM dns_events ORDER BY ts DESC LIMIT ? OFFSET ?",
        (per, (page-1)*per)).fetchall()]
    total = db.execute("SELECT COUNT(*) FROM dns_events").fetchone()[0]
    return render_template("logs.html", logs=rows, page=page,
                           pages=max(1,(total+per-1)//per), total=total)

@app.route("/ai-analysis")
@login_required
def ai_analysis():
    db   = get_db()
    data = [dict(r) for r in db.execute(
        "SELECT * FROM dns_events WHERE is_alert=1 AND ai_explanation IS NOT NULL "
        "ORDER BY ts DESC LIMIT 30").fetchall()]
    return render_template("ai_analysis.html", analyses=data)

@app.route("/threat-intel")
@login_required
def threat_intel():
    db = get_db()
    by_type = [dict(r) for r in db.execute(
        "SELECT threat_type,COUNT(*) c,AVG(risk_score) avg_r FROM dns_events "
        "WHERE is_alert=1 GROUP BY threat_type ORDER BY c DESC").fetchall()]
    top_ips = [dict(r) for r in db.execute(
        "SELECT response_ip,COUNT(*) c FROM dns_events WHERE is_alert=1 "
        "GROUP BY response_ip ORDER BY c DESC LIMIT 10").fetchall()]
    top_dom = [dict(r) for r in db.execute(
        "SELECT domain,COUNT(*) c FROM dns_events WHERE is_alert=1 "
        "GROUP BY domain ORDER BY c DESC LIMIT 10").fetchall()]
    return render_template("threat_intel.html",
                           by_type=by_type, top_ips=top_ips, top_dom=top_dom)

@app.route("/settings", methods=["GET","POST"])
@login_required
def settings():
    db = get_db()
    if request.method == "POST":
        for k in ["trusted_dns","alert_threshold","ai_model","openrouter_key","auto_block","retention_days"]:
            v = request.form.get(k,"")
            db.execute("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)",(k,v))
        db.commit()
        flash("Settings saved.","success")
    cfg = {r["key"]:r["value"] for r in db.execute("SELECT key,value FROM settings").fetchall()}
    return render_template("settings.html", cfg=cfg)

@app.route("/status")
@login_required
def status():
    db  = get_db()
    cfg = {r["key"]:r["value"] for r in db.execute("SELECT key,value FROM settings").fetchall()}
    ai_key = cfg.get("openrouter_key","") or os.environ.get("OPENROUTER_API_KEY","")
    return render_template("status.html",
                           db_ok=True,
                           ai_ok=bool(ai_key),
                           ai_model=cfg.get("ai_model","gpt-4o-mini"))

@app.route("/about")
@login_required
def about():
    return render_template("about.html")

# ═══════════════════════════════════════════════════════════════
# API ENDPOINTS
# ═══════════════════════════════════════════════════════════════

@app.route("/api/events/live")
@login_required
def api_live():
    db   = get_db()
    rows = [dict(r) for r in db.execute(
        "SELECT * FROM dns_events ORDER BY ts DESC LIMIT 25").fetchall()]
    return jsonify(rows)

@app.route("/api/events/stats")
@login_required
def api_stats():
    db    = get_db()
    total = db.execute("SELECT COUNT(*) FROM dns_events").fetchone()[0]
    alrts = db.execute("SELECT COUNT(*) FROM dns_events WHERE is_alert=1").fetchone()[0]
    hour  = db.execute("SELECT COUNT(*) FROM dns_events WHERE ts > datetime('now','-1 hour')").fetchone()[0]
    avg_r = db.execute("SELECT AVG(risk_score) FROM dns_events WHERE is_alert=1").fetchone()[0] or 0
    blkd  = db.execute("SELECT COUNT(*) FROM blocked_ips").fetchone()[0]
    return jsonify({"total":total,"alerts":alrts,"hour":hour,
                    "avg_risk":round(avg_r,2),"blocked":blkd,
                    "threat_rate":round(alrts/total*100 if total else 0,1)})

@app.route("/api/chart/traffic")
@login_required
def api_chart_traffic():
    db = get_db()
    now    = datetime.utcnow()
    labels, totals, alert_vals = [], [], []
    for i in range(23,-1,-1):
        t0 = (now - timedelta(hours=i+1)).isoformat()
        t1 = (now - timedelta(hours=i)).isoformat()
        t  = db.execute("SELECT COUNT(*) FROM dns_events WHERE ts BETWEEN ? AND ?", (t0,t1)).fetchone()[0]
        a  = db.execute("SELECT COUNT(*) FROM dns_events WHERE is_alert=1 AND ts BETWEEN ? AND ?", (t0,t1)).fetchone()[0]
        labels.append((now-timedelta(hours=i)).strftime("%H:00"))
        totals.append(t); alert_vals.append(a)
    return jsonify({"labels":labels,"total":totals,"alerts":alert_vals})

@app.route("/api/chart/threats")
@login_required
def api_chart_threats():
    db   = get_db()
    rows = [dict(r) for r in db.execute(
        "SELECT threat_type,COUNT(*) c FROM dns_events WHERE is_alert=1 "
        "AND threat_type IS NOT NULL GROUP BY threat_type").fetchall()]
    return jsonify(rows)

@app.route("/api/simulate", methods=["POST"])
@login_required
def api_simulate():
    event = simulate_attack()
    db    = get_db()
    db.execute("""INSERT INTO dns_events
        (domain,source_ip,response_ip,ttl,query_type,detection,threat_type,
         risk_score,ai_explanation,ai_mitigation,is_alert,ts)
        VALUES(:domain,:source_ip,:response_ip,:ttl,:query_type,:detection,:threat_type,
               :risk_score,:ai_explanation,:ai_mitigation,:is_alert,:ts)""", event)
    db.commit()
    return jsonify({"status":"ok","event":event})

@app.route("/api/analyze/<int:eid>", methods=["POST"])
@login_required
def api_analyze(eid):
    db    = get_db()
    row   = db.execute("SELECT * FROM dns_events WHERE id=?", (eid,)).fetchone()
    if not row:
        return jsonify({"error":"not found"}), 404
    result = ai_analyze(dict(row))
    # Update record with AI data
    db.execute("UPDATE dns_events SET ai_explanation=?,ai_mitigation=? WHERE id=?",
               (result.get("explanation",""), result.get("mitigation",""), eid))
    db.commit()
    return jsonify(result)

@app.route("/api/block-ip", methods=["POST"])
@login_required
def api_block_ip():
    ip = request.json.get("ip","")
    if not ip: return jsonify({"error":"no ip"}), 400
    db = get_db()
    db.execute("INSERT OR IGNORE INTO blocked_ips(ip,reason,blocked_at) VALUES(?,?,?)",
               (ip,"Manually blocked", datetime.utcnow().isoformat()))
    db.commit()
    return jsonify({"status":"blocked","ip":ip})

@app.route("/api/settings", methods=["POST"])
@login_required
def api_settings():
    db = get_db()
    for k,v in (request.json or {}).items():
        db.execute("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)",(k,str(v)))
    db.commit()
    return jsonify({"status":"saved"})

@app.route("/api/health")
def api_health():
    return jsonify({"status":"ok","ts":datetime.utcnow().isoformat()})

# ═══════════════════════════════════════════════════════════════
# STARTUP
# ═══════════════════════════════════════════════════════════════

init_db()
seed_demo_data()

if __name__ == "__main__":
    port  = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG","false").lower() == "true"
    print(f"\n  DNS Shield AI →  http://localhost:{port}")
    print(f"  Login: {ADMIN_USER} / {ADMIN_PASS}\n")
    app.run(host="0.0.0.0", port=port, debug=debug)
