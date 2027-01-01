import os
import re
import io
import joblib
import sqlite3
import secrets
import hashlib
import socket
import ipaddress
import urllib.request
import urllib.error
from datetime import datetime, timedelta
from urllib.parse import urljoin, urlparse
from flask import Flask, jsonify, render_template, request, redirect, session, url_for
from werkzeug.security import generate_password_hash, check_password_hash
from features import normalize, is_trusted, warning_signs, parse, registered_domain

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_PATH = os.path.join(BASE_DIR, "phishguard.db")
MODEL_PATH = os.path.join(BASE_DIR, "model.joblib")

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-only-change-before-going-live")
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

@app.errorhandler(413)
def file_too_large(error):
    return jsonify(error="That file is too large. Please upload a file smaller than 10 MB."), 413
model = joblib.load(MODEL_PATH)

def db():
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
 def send_reset_email(email, token):
    base_url = os.environ.get("APP_BASE_URL", "http://127.0.0.1:5000").rstrip("/")
    link = base_url + "/reset-password/" + token
    host = os.environ.get("SMTP_HOST")
    username = os.environ.get("SMTP_USERNAME")
    password = os.environ.get("SMTP_PASSWORD")
    if not host or not username or not password:
        print("Password reset link: " + link, flush=True)
        return
    import smtplib
    from email.message import EmailMessage
    port = int(os.environ.get("SMTP_PORT", "587"))
    message = EmailMessage()
    message["Subject"] = "Reset your PhishGuard password"
    message["From"] = os.environ.get("SMTP_FROM", username)
    message["To"] = email
    message.set_content(
        "Hello,\n\n"
        "We received a request to reset your PhishGuard password.\n\n"
        "Open this link to choose a new password:\n" + link + "\n\n"
        "This link will expire in one hour. If you did not ask for this, "
        "you can ignore this email.\n\n"
        "PhishGuard"
    )
    if port == 465:
        server = smtplib.SMTP_SSL(host, port, timeout=10)
    else:
        server = smtplib.SMTP(host, port, timeout=10)
        server.starttls()
    with server:
        server.login(username, password)
        server.send_message(message)
    conn = db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            url TEXT,
            verdict TEXT,
            score INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS password_resets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            token_hash TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            used INTEGER DEFAULT 0
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS quiz_scores (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            score INTEGER,
            total INTEGER,
            weakness TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()

init_db()

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def is_public_host(host):
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False
    return True

def expand_url(url):
    current = url if "://" in url else "http://" + url
    opener = urllib.request.build_opener(NoRedirect)
    for _ in range(5):
        host = parse(current).hostname or ""
        if not host or not is_public_host(host):
            break
        moved = None
        for method in ("HEAD", "GET"):
            req = urllib.request.Request(current, method=method,
                                         headers={"User-Agent": "Mozilla/5.0 PhishGuard/1.0"})
            try:
                resp = opener.open(req, timeout=4)
                resp.close()
                break
            except urllib.error.HTTPError as e:
                location = e.headers.get("Location")
                if e.code in (301, 302, 303, 307, 308) and location:
                    moved = urljoin(current, location)
                    break
                continue
            except Exception:
                continue
        if not moved:
            break
        current = moved
    return current

def check(url, expand=True):
    original_url = url
    final_url = expand_url(url) if expand else url
    url = final_url
    host = parse(url).hostname or ""
    if not host:
        raise ValueError("no host")
    trusted = is_trusted(url)
    score = 0.0 if trusted else float(model.predict_proba([normalize(url)])[0][1])
    signs = [] if trusted else warning_signs(url)
    evidence = [s for s in signs if s["code"] != "no_https"]
    if any(s["severity"] == "high" for s in signs):
        score = max(score, 0.85)
    elif evidence:
        score = max(score, 0.55)
    if registered_domain(host) in {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy", "cutt.ly", "shorturl.at"}:
        score = 0.6
        trusted = False
    verdict = "phishing" if score >= 0.95 or (score >= 0.75 and evidence) else "suspicious" if score >= 0.5 else "safe"
    return {"url": url, "domain": registered_domain(host), "score": round(score * 100),
            "verdict": verdict, "trusted": trusted, "reasons": signs,
            "original_url": original_url, "final_url": final_url,
            "expanded": final_url != original_url}
@app.get("/health")
def health():
    return jsonify(status="ok")
@app.get("/")
def home():
    return render_template("index.html", user_name=session.get("name"))

@app.route("/signup", methods=["GET", "POST"])
def signup():
    error = None
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not name or not email or len(password) < 6:
            error = "Please enter your name, email address and a password of at least six characters."
        else:
            conn = db()
            try:
                cur = conn.execute(
                    "INSERT INTO users (name, email, password) VALUES (?, ?, ?)",
                    (name, email, generate_password_hash(password))
                )
                conn.commit()
                session["user_id"] = cur.lastrowid
                session["name"] = name
                return redirect(url_for("home"))
            except sqlite3.IntegrityError:
                error = "An account with this email address already exists. Please sign in."
            finally:
                conn.close()
    return render_template("signup.html", error=error)

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        conn = db()
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        conn.close()
        if user and check_password_hash(user["password"], password):
            session["user_id"] = user["id"]
            session["name"] = user["name"]
            if request.form.get("remember"):
                session.permanent = True
            return redirect(url_for("home"))
        error = "The email address or password you entered is incorrect. Please try again."
    return render_template("login.html", error=error)

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    message = None
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        conn = db()
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if user:
            token = secrets.token_urlsafe(32)
            token_hash = hashlib.sha256(token.encode()).hexdigest()
            expires = (datetime.utcnow() + timedelta(hours=1)).isoformat()
            conn.execute(
                "INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (?, ?, ?)",
                (user["id"], token_hash, expires)
            )
            conn.commit()
            send_reset_email(user["email"], token)
        conn.close()
        message = "If an account exists for that email address, password reset instructions have been sent."
    return render_template("forgot.html", message=message)

@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    conn = db()
    row = conn.execute(
        "SELECT * FROM password_resets WHERE token_hash = ? AND used = 0",
        (token_hash,)
    ).fetchone()
    if not row or row["expires_at"] < datetime.utcnow().isoformat():
        conn.close()
        return render_template("reset.html", error="This password reset link is invalid or has expired.", token=token)
    error = None
    if request.method == "POST":
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        if len(password) < 6:
            error = "Please choose a password of at least six characters."
        elif password != confirm:
            error = "The passwords you entered do not match."
        else:
            conn.execute("UPDATE users SET password = ? WHERE id = ?",
                         (generate_password_hash(password), row["user_id"]))
            conn.execute("UPDATE password_resets SET used = 1 WHERE id = ?", (row["id"],))
            conn.commit()
            conn.close()
            return redirect(url_for("login"))
    conn.close()
    return render_template("reset.html", error=error, token=token)

@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))

@app.get("/check")
def api():
    try:
        result = check(request.args.get("url", "")[:2000])
        if not result.get("trusted"):
            hit = check_favicon_clone(result.get("final_url", ""))
            if hit:
                result["score"] = min(100, result.get("score", 0) + 40)
                result.setdefault("reasons", []).append({
                    "code": "favicon_clone",
                    "severity": "high",
                    "title": f"Favicon copied from {hit['brand']}",
                    "detail": f"This site uses {hit['brand']}'s icon but is not {hit['domain']}.",
                })
            cloak = check_cloaking(result.get("final_url", ""))
            result["cloaking"] = cloak
            if cloak.get("cloaking"):
                result["score"] = min(100, result.get("score", 0) + 30)
                result.setdefault("reasons", []).append({
                    "code": "cloaking",
                    "severity": "high",
                    "title": "Different page on mobile and desktop",
                    "detail": " ".join(cloak.get("reasons", [])),
                })
            if result["score"] >= 60:
                result["verdict"] = "phishing"
            elif result["score"] >= 30 and result.get("verdict") == "safe":
                result["verdict"] = "suspicious"
        conn = db()
        conn.execute(
            "INSERT INTO checks (user_id, url, verdict, score) VALUES (?, ?, ?, ?)",
            (session.get("user_id"), result["url"], result["verdict"], result["score"])
        )
        conn.commit()
        conn.close()
        return jsonify(result)
    except ValueError:
        return jsonify(error="Please enter a full web address, such as https://example.co.uk."), 400

@app.get("/simulator")
def simulator():
    return render_template("simulator.html", user_name=session.get("name"))

@app.get("/simulate")
def simulate():
    try:
        return jsonify(check(request.args.get("url", "")[:500], expand=False))
    except ValueError:
        return jsonify(error="bad url"), 400

@app.get("/quiz")
def quiz():
    return render_template("quiz.html", user_name=session.get("name"))

@app.post("/quiz-score")
def quiz_score():
    data = request.get_json(silent=True) or {}
    conn = db()
    conn.execute(
        "INSERT INTO quiz_scores (user_id, score, total, weakness) VALUES (?, ?, ?, ?)",
        (session.get("user_id"), int(data.get("score", 0)),
         int(data.get("total", 0)), str(data.get("weakness", ""))[:60])
    )
    conn.commit()
    conn.close()
    return jsonify(saved=True, logged_in=bool(session.get("user_id")))

DESKTOP_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"
MOBILE_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"

def fetch_page(url, user_agent):
    current = url if "://" in url else "http://" + url
    opener = urllib.request.build_opener(NoRedirect)
    for _ in range(3):
        host = parse(current).hostname or ""
        if not host or not is_public_host(host):
            return None
        req = urllib.request.Request(current, headers={"User-Agent": user_agent})
        try:
            resp = opener.open(req, timeout=5)
            body = resp.read(200000).decode("utf-8", "ignore")
            resp.close()
            title = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
            return {
                "url": current,
                "size": len(body),
                "title": (title.group(1).strip()[:120] if title else ""),
                "forms": body.lower().count("<form"),
                "password_fields": body.lower().count('type="password"') + body.lower().count("type='password'"),
            }
        except urllib.error.HTTPError as e:
            location = e.headers.get("Location")
            if e.code in (301, 302, 303, 307, 308) and location:
                current = urljoin(current, location)
                continue
            return None
        except Exception:
            return None
    return None

def check_cloaking(url):
    desktop = fetch_page(url, DESKTOP_UA)
    mobile = fetch_page(url, MOBILE_UA)
    if not desktop or not mobile:
        return {"checked": False, "cloaking": False,
                "detail": "The site did not answer, so we could not compare the two versions."}
    reasons = []
    if mobile["password_fields"] > desktop["password_fields"]:
        reasons.append("The mobile version asks for a password, the desktop version does not.")
    if desktop["title"] and mobile["title"] and desktop["title"].lower() != mobile["title"].lower():
        reasons.append("The page title changes between desktop and mobile.")
    if desktop["forms"] != mobile["forms"]:
        reasons.append("The number of forms is different on mobile.")
    big = max(desktop["size"], mobile["size"])
    small = max(1, min(desktop["size"], mobile["size"]))
    if big / small > 3:
        reasons.append("One version is more than three times bigger than the other.")
    return {"checked": True, "cloaking": bool(reasons), "reasons": reasons,
            "desktop": desktop, "mobile": mobile}

BRANDS = {
    "PayPal": "paypal.com",
    "Google": "google.com",
    "Microsoft": "microsoft.com",
    "Amazon": "amazon.com",
    "SBI": "sbi.co.in",
    "HDFC Bank": "hdfcbank.com",
    "ICICI Bank": "icicibank.com",
    "Instagram": "instagram.com",
    "Facebook": "facebook.com",
    "Netflix": "netflix.com",
}
_brand_hashes = {}

def _favicon_hash(domain):
    try:
        u = "https://www.google.com/s2/favicons?domain=" + domain + "&sz=64"
        with urllib.request.urlopen(u, timeout=5) as r:
            data = r.read()
        if len(data) > 100:
            return hashlib.md5(data).hexdigest()
    except Exception:
        pass
    return None

def check_favicon_clone(url):
    host = urlparse(url).hostname or ""
    host = host.lower().removeprefix("www.")
    if not host:
        return None
    reg = registered_domain(host)
    target = _favicon_hash(host)
    if not target:
        return None
    for brand, domain in BRANDS.items():
        if reg == domain:
            continue
        if domain not in _brand_hashes:
            _brand_hashes[domain] = _favicon_hash(domain)
        if _brand_hashes[domain] and _brand_hashes[domain] == target:
            return {"brand": brand, "domain": domain}
    return None

@app.get("/favicon-clone")
def favicon_clone():
    url = request.args.get("url", "")[:2000]
    hit = check_favicon_clone(url)
    return jsonify(checked=True, clone=bool(hit),
                   brand=hit["brand"] if hit else None)

@app.get("/cloaking")
def cloaking():
    url = request.args.get("url", "")[:2000]
    return jsonify(check_cloaking(url))

_ocr_engine = None

def read_photo_text(data):
    global _ocr_engine
    import numpy as np
    from PIL import Image
    if _ocr_engine is None:
        from rapidocr_onnxruntime import RapidOCR
        _ocr_engine = RapidOCR()
    image = Image.open(io.BytesIO(data)).convert("RGB")
    if image.width > 1600:
        image = image.resize((1600, int(image.height * 1600 / image.width)))
    result, _ = _ocr_engine(np.array(image))
    if not result:
        return ""
    return "\n".join(line[1] for line in result)

@app.get("/screenshot")
def screenshot_page():
    return """
    <h2>Check a screenshot</h2>
    <form method="post" action="/screenshot" enctype="multipart/form-data">
      <input type="file" name="photo" accept="image/*">
      <button type="submit">Check</button>
    </form>
    """

@app.post("/screenshot")
def screenshot_check():
    photo = request.files.get("photo")
    if not photo:
        return jsonify(error="No photo received"), 400
    data = photo.read(8000000)
    try:
        text = read_photo_text(data)
    except Exception as e:
        return jsonify(error="Could not read the photo: " + str(e)), 400
    low = text.lower()
    urls = re.findall(r"(?:https?://|www\.)[^\s]+|[a-z0-9-]+\.(?:com|in|net|org|io|me|co|xyz|top|click|link)(?:/[^\s]*)?", low)
    urls = list(dict.fromkeys(u.strip(".,)") for u in urls))[:5]
    reasons = []
    score = 0
    danger_words = {
        "otp": "It asks for an OTP",
        "password": "It asks for a password",
        "pin": "It asks for a PIN",
        "cvv": "It asks for the card CVV",
        "urgent": "It pressures you to act fast",
        "immediately": "It pressures you to act fast",
        "blocked": "It threatens that the account will be blocked",
        "suspended": "It threatens that the account will be blocked",
        "verify now": "It tells you to verify now",
        "click here": "It tells you to click a link",
        "won": "It promises a prize",
        "prize": "It promises a prize",
        "kyc": "It uses KYC to scare you",
    }
    for word, why in danger_words.items():
        if re.search(r"\b" + re.escape(word) + r"\b", low) and why not in reasons:
            reasons.append(why)
            score += 15
    brands_found = [b for b in BRANDS if b.lower().split()[0] in low]
    url_results = []
    for u in urls:
        try:
            r = check(u if "://" in u else "http://" + u)
            url_results.append({"url": u, "score": r["score"], "verdict": r["verdict"], "domain": r["domain"]})
            score = max(score, r["score"])
        except Exception:
            url_results.append({"url": u, "score": None, "verdict": "could not check"})
    if brands_found and urls:
        real = [BRANDS[b] for b in brands_found]
        if not any(any(d in u for d in real) for u in urls):
            reasons.append("It uses the name " + ", ".join(brands_found) + " but the link is not their real site")
            score += 30
    score = min(100, score)
    verdict = "phishing" if score >= 60 else "suspicious" if score >= 30 else "safe"
    conn = db()
    conn.execute(
        "INSERT INTO checks (user_id, url, verdict, score) VALUES (?, ?, ?, ?)",
        (session.get("user_id"), "screenshot", verdict, score)
    )
    conn.commit()
    conn.close()
    return jsonify(text=text, urls=url_results, brands=brands_found,
                   reasons=reasons, score=score, verdict=verdict)
@app.get("/screenshot-page")
def screenshot_pretty_page():
    return render_template("screenshot.html", user_name=session.get("name"))
@app.get("/history")
def history():
    user_id = session.get("user_id")
    if not user_id:
        return jsonify(logged_in=False, stats={"c": 0, "s": 0, "w": 0, "p": 0}, recent=[])
    conn = db()
    rows = conn.execute(
                "SELECT url, verdict, score, created_at FROM checks WHERE user_id = ? ORDER BY id DESC",
        (user_id,)
    ).fetchall()
    conn.close()
    stats = {"c": len(rows),
             "s": sum(1 for r in rows if r["verdict"] == "safe"),
             "w": sum(1 for r in rows if r["verdict"] == "suspicious"),
             "p": sum(1 for r in rows if r["verdict"] == "phishing")}
    recent = []
    for r in rows[:5]:
        if r["url"] in ("screenshot", "voice"):
            kind = r["url"]
            label = "Screenshot check" if kind == "screenshot" else "Voice recording"
        else:
            kind = "link"
            host = parse(r["url"]).hostname or r["url"]
            label = registered_domain(host.removeprefix("www."))
        recent.append({"domain": label, "kind": kind,
                       "verdict": r["verdict"], "score": r["score"], "time": r["created_at"]})
    return jsonify(logged_in=True, stats=stats, recent=recent)
_voice_model = None

def transcribe_audio(path):
    global _voice_model
    if _voice_model is None:
        from faster_whisper import WhisperModel
        _voice_model = WhisperModel("small", device="cpu", compute_type="int8")
    segments, info = _voice_model.transcribe(
        path,
        beam_size=5,
        language="hi",
        task="translate",
        initial_prompt="OTP, KYC, bank account, UPI, PIN, CVV, verify, blocked, urgent",
    )
    text = " ".join(segment.text for segment in segments)
    return text, info.language

@app.get("/voice")
def voice_page():
    return """
    <h2>Check a voice recording</h2>
    <form method="post" action="/voice" enctype="multipart/form-data">
      <input type="file" name="audio" accept="audio/*">
      <button type="submit">Check</button>
    </form>
    """

@app.post("/voice")
def voice_check():
    import tempfile
    audio = request.files.get("audio")
    if not audio or not audio.filename:
        return jsonify(error="No audio file received"), 400
    suffix = os.path.splitext(audio.filename)[1].lower() or ".wav"
    if suffix not in {".wav", ".mp3", ".m4a", ".ogg", ".opus", ".webm", ".flac"}:
        return jsonify(error="Please upload a WAV, MP3, M4A, OGG, OPUS, WEBM or FLAC file."), 400
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=suffix)
    try:
        audio.save(tmp.name)
        tmp.close()
        text, language = transcribe_audio(tmp.name)
    except Exception as e:
        return jsonify(error="Could not read the audio: " + str(e)), 400
    finally:
        tmp.close()
        if os.path.exists(tmp.name):
            os.unlink(tmp.name)
    low = text.lower()
    danger_words = {
        "otp": (40, "It asks for an OTP"),
        "account will be closed": (30, "It threatens that the account will be closed"),
        "bank": (10, "It claims to be from a bank"),
        "kyc": (30, "It uses KYC to scare you"),
        "upi": (20, "It mentions UPI"),
        "pin": (30, "It asks for a PIN"),
        "cvv": (30, "It asks for the card CVV"),
        "verify": (15, "It tells you to verify"),
        "blocked": (20, "It threatens that the account will be blocked"),
        "urgent": (15, "It pressures you to act fast"),
    }
    matched = []
    reasons = []
    score = 0
    for word, (points, why) in danger_words.items():
        if re.search(r"\b" + re.escape(word) + r"\b", low):
            matched.append(word)
            reasons.append(why)
            score += points
    score = min(100, score)
    verdict = "phishing" if score >= 60 else "suspicious" if score >= 30 else "safe"
    conn = db()
    conn.execute(
        "INSERT INTO checks (user_id, url, verdict, score) VALUES (?, ?, ?, ?)",
        (session.get("user_id"), "voice", verdict, score)
    )
    conn.commit()
    conn.close()
    return jsonify(text=text, language=language, matched_keywords=matched,
                   reasons=reasons, score=score, verdict=verdict)
def send_reset_email(email, token):
    base_url = os.environ.get("APP_BASE_URL", "http://127.0.0.1:5000").rstrip("/")
    link = base_url + "/reset-password/" + token
    host = os.environ.get("SMTP_HOST")
    username = os.environ.get("SMTP_USERNAME")
    password = os.environ.get("SMTP_PASSWORD")
    if not host or not username or not password:
        print("Password reset link: " + link, flush=True)
        return
    import smtplib
    from email.message import EmailMessage
    port = int(os.environ.get("SMTP_PORT", "587"))
    message = EmailMessage()
    message["Subject"] = "Reset your PhishGuard password"
    message["From"] = os.environ.get("SMTP_FROM", username)
    message["To"] = email
    message.set_content(
        "Hello,\n\n"
        "We received a request to reset your PhishGuard password.\n\n"
        "Open this link to choose a new password:\n" + link + "\n\n"
        "This link will expire in one hour. If you did not ask for this, "
        "you can ignore this email.\n\n"
        "PhishGuard"
    )
    if port == 465:
        server = smtplib.SMTP_SSL(host, port, timeout=10)
    else:
        server = smtplib.SMTP(host, port, timeout=10)
        server.starttls()
    with server:
        server.login(username, password)
        server.send_message(message)
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)),
            debug=os.environ.get("FLASK_DEBUG") == "1")