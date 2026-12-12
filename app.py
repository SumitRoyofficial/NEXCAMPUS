import os
import re
import hmac
import uuid
import shutil
import random
import sqlite3
import secrets
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
from flask import Flask, render_template, request, session, redirect, url_for, jsonify, send_file, make_response
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from werkzeug.middleware.proxy_fix import ProxyFix

import config
from database import init_db, get_db_connection
from otp_service import create_and_send_otp, verify_otp_code, send_gmail_message, normalize_gmail, is_valid_gmail
from pdf_service import generate_application_pdf
from helpline_service import get_helpline_reply
from crypto_utils import SENSITIVE_APP_COLS, encrypt_val, decrypt_app_row

IST = ZoneInfo("Asia/Kolkata")
app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.secret_key = config.SECRET_KEY
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = config.COOKIE_SECURE
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=2)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024  # 1 MB max upload

MAX_PDF_BYTES = 400 * 1024
ALLOWED_CASTES = ("GENERAL", "OBC-A", "OBC-B", "SC", "ST", "EWS", "OTHER")
ALLOWED_DOC_TYPES = [
    "Higher Secondary Result",
    "Age Proof",
    "Aadhaar Card",
    "PAN Card",
    "Ration Card",
    "Caste Certificate",
]

init_db()


def now_ist():
    return datetime.now(IST).replace(tzinfo=None)


def get_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


app.jinja_env.globals["csrf_token"] = get_csrf_token


@app.before_request
def verify_csrf():
    session.permanent = True
    if request.method == "POST":
        expected = (session.get("csrf_token") or "").encode("utf-8")
        submitted = (request.form.get("csrf_token") or request.headers.get("X-CSRFToken") or "").encode("utf-8")
        if not expected or not submitted or not hmac.compare_digest(expected, submitted):
            return "Security Error: Invalid or missing CSRF token. Please refresh the page and try again.", 400


@app.errorhandler(413)
def file_too_large(e):
    return "Uploaded file is too large (maximum 400 KB PDF allowed). Please go back and choose a smaller file.", 413


def get_client_ip():
    return request.remote_addr or "127.0.0.1"


def safe_send_email(to_email, subject, body):
    try:
        ok, _ = send_gmail_message(to_email, subject, body)
        return ok
    except Exception:
        return False


def generate_captcha():
    chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    answer = "".join(random.choice(chars) for _ in range(5))
    cid = secrets.token_urlsafe(16)
    now = now_ist()
    exp = (now + timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db_connection()
    conn.execute("DELETE FROM captchas WHERE expires_at < ?", (now.strftime("%Y-%m-%d %H:%M:%S"),))
    conn.execute("INSERT INTO captchas (captcha_id, answer, expires_at) VALUES (?, ?, ?)", (cid, answer, exp))
    conn.commit()
    conn.close()
    session["captcha_id"] = cid
    palette = ["#22d3ee", "#a5b4fc", "#e879f9", "#34d399", "#f8fafc"]
    lines = "".join(f'<line x1="{random.randint(0,200)}" y1="{random.randint(0,54)}" x2="{random.randint(0,200)}" y2="{random.randint(0,54)}" stroke="{random.choice(palette)}" stroke-width="1.3" opacity="0.45"/>' for _ in range(4))
    dots = "".join(f'<circle cx="{random.randint(5,195)}" cy="{random.randint(5,49)}" r="1.4" fill="{random.choice(palette)}" opacity="0.5"/>' for _ in range(18))
    letters = "".join(f'<text x="{24 + i*36}" y="{random.randint(33,41)}" transform="rotate({random.randint(-18,18)} {24 + i*36} 37)" font-family="Sora, monospace" font-size="25" font-weight="800" fill="{palette[i % len(palette)]}">{ch}</text>' for i, ch in enumerate(answer))
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 54" width="200" height="54" style="display:block; margin:0 auto;">{lines}{dots}{letters}</svg>'


def verify_captcha_once(submitted):
    cid = session.pop("captcha_id", None)
    if not cid or not submitted:
        return False
    conn = get_db_connection()
    row = conn.execute("SELECT answer, expires_at FROM captchas WHERE captcha_id = ?", (cid,)).fetchone()
    conn.execute("DELETE FROM captchas WHERE captcha_id = ?", (cid,))
    conn.commit()
    conn.close()
    if not row or now_ist() > datetime.strptime(row["expires_at"], "%Y-%m-%d %H:%M:%S"):
        return False
    return hmac.compare_digest(submitted.strip().upper().encode("utf-8"), row["answer"].upper().encode("utf-8"))


def is_account_locked(lock_key):
    conn = get_db_connection()
    row = conn.execute("SELECT locked_until FROM login_attempts WHERE account_id = ?", (lock_key,)).fetchone()
    conn.close()
    if row and row["locked_until"]:
        until = datetime.strptime(row["locked_until"], "%Y-%m-%d %H:%M:%S")
        now = now_ist()
        if now < until:
            mins = int((until - now).total_seconds() // 60) + 1
            return True, f"Too many failed login attempts. Try again in {mins} minute(s)."
    return False, ""


def record_failed_login(lock_key):
    conn = get_db_connection()
    now = now_ist()
    row = conn.execute("SELECT fail_count, locked_until FROM login_attempts WHERE account_id = ?", (lock_key,)).fetchone()
    count = (row["fail_count"] if row else 0) + 1
    if row and row["locked_until"] and now >= datetime.strptime(row["locked_until"], "%Y-%m-%d %H:%M:%S"):
        count = 1
    locked_until = (now + timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S") if count >= 5 else None
    conn.execute(
        "INSERT INTO login_attempts (account_id, fail_count, locked_until) VALUES (?, ?, ?) ON CONFLICT(account_id) DO UPDATE SET fail_count=excluded.fail_count, locked_until=excluded.locked_until",
        (lock_key, count, locked_until),
    )
    conn.commit()
    conn.close()


def clear_failed_logins(lock_key):
    conn = get_db_connection()
    conn.execute("DELETE FROM login_attempts WHERE account_id = ?", (lock_key,))
    conn.commit()
    conn.close()


def record_login_history(conn, account_id, role, action_type, ip_address):
    now = now_ist()
    conn.execute(
        "INSERT INTO login_history (account_id, role, action_type, ip_address, event_date, event_time, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (account_id, role, action_type, ip_address, now.strftime("%Y-%m-%d"), now.strftime("%H:%M:%S"), now.strftime("%Y-%m-%d %H:%M:%S")),
    )


def cleanup_closed_sessions():
    conn = get_db_connection()
    now_dt = now_ist()
    now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
    for r in conn.execute("SELECT id, account_id, role, ip_address, closing_at, last_seen FROM login_sessions WHERE is_active = 1").fetchall():
        expired = False
        if r["closing_at"] and (now_dt - datetime.strptime(r["closing_at"], "%Y-%m-%d %H:%M:%S")).total_seconds() >= 15:
            expired = True
        elif r["last_seen"] and (now_dt - datetime.strptime(r["last_seen"], "%Y-%m-%d %H:%M:%S")).total_seconds() >= 300:
            expired = True
        if expired:
            conn.execute("UPDATE login_sessions SET is_active = 0, logout_at = ? WHERE id = ?", (now_str, r["id"]))
            if r["role"] == "user":
                conn.execute("UPDATE users SET last_logout = ?, is_active_session = 0 WHERE user_id = ?", (now_str, r["account_id"]))
            elif r["role"] == "admin":
                conn.execute("UPDATE admins SET last_logout = ? WHERE admin_id = ?", (now_str, r["account_id"]))
            record_login_history(conn, r["account_id"], r["role"], "AUTO_LOGOUT_TAB_CLOSED", r["ip_address"] or "0.0.0.0")
    two_hours_ago = (now_dt - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
    conn.execute("DELETE FROM otp_rate_limits WHERE created_at < ?", (two_hours_ago,))
    one_day_ago = (now_dt - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
    conn.execute("DELETE FROM otp_verifications WHERE created_at < ?", (one_day_ago,))
    conn.execute("DELETE FROM login_attempts WHERE locked_until IS NOT NULL AND locked_until < ?", (two_hours_ago,))
    conn.commit()
    conn.close()


def get_active_user():
    cleanup_closed_sessions()
    if session.get("role") != "user":
        return None
    user_id, token = session.get("account_id"), session.get("session_token")
    if not user_id or not token:
        return None
    conn = get_db_connection()
    active = conn.execute("SELECT id FROM login_sessions WHERE account_id=? AND role='user' AND session_token=? AND is_active=1", (user_id, token)).fetchone()
    if not active:
        conn.close()
        session.clear()
        return None
    user = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
    conn.close()
    if not user or user["approval_status"] != "Approved":
        session.clear()
        return None
    return user


def get_active_admin():
    cleanup_closed_sessions()
    if session.get("role") != "admin":
        return None
    admin_id, token = session.get("account_id"), session.get("session_token")
    if not admin_id or not token:
        return None
    conn = get_db_connection()
    active = conn.execute("SELECT id FROM login_sessions WHERE account_id=? AND role='admin' AND session_token=? AND is_active=1", (admin_id, token)).fetchone()
    if not active:
        conn.close()
        session.clear()
        return None
    admin = conn.execute("SELECT * FROM admins WHERE admin_id = ? AND is_active = 1", (admin_id,)).fetchone()
    conn.close()
    if not admin:
        session.clear()
        return None
    return admin


def is_application_form_completed(app_row):
    if not app_row:
        return False
    required_cols = [
        "full_name", "father_name", "mother_name", "hs_reg_no", "hs_roll_no",
        "dob", "caste_category", "student_id", "college_name",
        "address", "state", "district", "pin_code",
        "comm_address", "comm_state", "comm_district", "comm_pin_code",
        "student_aadhaar", "father_aadhaar", "mother_aadhaar",
        "student_pan", "father_pan", "mother_pan",
        "student_religion", "father_religion", "mother_religion",
        "father_voter_id", "mother_voter_id",
        "student_ration_card", "father_ration_card", "mother_ration_card",
        "bank_name", "branch_name", "bank_account_no", "ifsc_code",
    ]
    return all(bool(app_row[c]) for c in required_cols)


def get_required_docs_for_caste(caste_category):
    base = ["Higher Secondary Result", "Age Proof", "Aadhaar Card", "PAN Card", "Ration Card"]
    if caste_category and caste_category.strip().upper() != "GENERAL":
        base.append("Caste Certificate")
    return base


@app.route("/api/tab-closing", methods=["POST"])
def api_tab_closing():
    token = session.get("session_token")
    if token:
        conn = get_db_connection()
        conn.execute("UPDATE login_sessions SET closing_at = ? WHERE session_token = ? AND is_active = 1", (now_ist().strftime("%Y-%m-%d %H:%M:%S"), token))
        conn.commit()
        conn.close()
    return ("", 204)


@app.route("/api/heartbeat", methods=["POST"])
def api_heartbeat():
    token = session.get("session_token")
    if token:
        conn = get_db_connection()
        conn.execute("UPDATE login_sessions SET closing_at = NULL, last_seen = ? WHERE session_token = ? AND is_active = 1", (now_ist().strftime("%Y-%m-%d %H:%M:%S"), token))
        conn.commit()
        conn.close()
    return jsonify({"ok": True})


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/helpline", methods=["POST"])
def api_helpline():
    data = request.get_json(silent=True) or {}
    msg = str(data.get("message") or "")
    lang = str(data.get("lang") or "en")
    return jsonify({"reply": get_helpline_reply(msg, lang)})


@app.route("/api/send-otp", methods=["POST"])
def api_send_otp():
    data = request.get_json(silent=True) or {}
    otp_type = str(data.get("type") or "").strip()
    target = str(data.get("target") or "").strip().lower()
    if otp_type != "gmail" or not is_valid_gmail(target):
        return jsonify({"success": False, "message": "Enter a valid @gmail.com address."}), 400
    ok, msg = create_and_send_otp(target, purpose="registration", ip_address=get_client_ip())
    return jsonify({"success": ok, "message": msg}), (200 if ok else 400)


@app.route("/register", methods=["GET", "POST"])
def register():
    error, message, form_data = None, None, {}
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        user_id = request.form.get("user_id", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        phone = request.form.get("phone", "").strip()
        gmail = normalize_gmail(request.form.get("gmail", ""))
        gmail_otp = request.form.get("gmail_otp", "").strip()
        form_data = {"full_name": full_name, "user_id": user_id, "phone": phone, "gmail": gmail}

        if not all([full_name, user_id, password, confirm_password, phone, gmail]):
            error = "Please fill in all required registration fields."
        elif config.GMAIL_OTP_REQUIRED and not gmail_otp:
            error = "Please enter the Gmail OTP."
        elif not re.fullmatch(r"[A-Za-z0-9_]{4,30}", user_id):
            error = "User ID may contain only letters, digits, and underscore (4-30 characters)."
        elif len(password) < 8:
            error = "Password must be at least 8 characters long."
        elif password != confirm_password:
            error = "Password and Confirm Password do not match."
        elif not re.fullmatch(r"\d{10}", phone):
            error = "Please enter a valid 10-digit Phone Number."
        elif not is_valid_gmail(gmail):
            error = "Please enter a valid Gmail address (ending with @gmail.com)."
        else:
            conn = get_db_connection()
            dup = conn.execute("SELECT 1 FROM users WHERE user_id=? OR gmail=?", (user_id, gmail)).fetchone()
            if dup:
                conn.close()
                error = "User ID or Gmail is already registered."
            else:
                ok_gmail, msg_gmail = verify_otp_code(gmail, gmail_otp, purpose="registration") if config.GMAIL_OTP_REQUIRED else (True, "Skipped")
                if not ok_gmail:
                    conn.close()
                    error = f"Gmail OTP Error: {msg_gmail}"
                else:
                    now = now_ist().strftime("%Y-%m-%d %H:%M:%S")
                    vflag = 1 if config.GMAIL_OTP_REQUIRED else 0
                    try:
                        conn.execute(
                            "INSERT INTO users (user_id, full_name, password_hash, phone, gmail, phone_verified, gmail_verified, approval_status, created_at) VALUES (?, ?, ?, ?, ?, 0, ?, 'Approved', ?)",
                            (user_id, full_name, generate_password_hash(password), phone, gmail, vflag, now),
                        )
                        conn.execute(
                            "INSERT INTO registrations (user_id, full_name, phone, gmail, status, reviewed_by, reviewed_at, created_at) VALUES (?, ?, ?, ?, 'Approved', 'AUTO', ?, ?)",
                            (user_id, full_name, phone, gmail, now, now),
                        )
                        conn.commit()
                        message = f"Registration successful for {full_name}! You can now log in using User ID '{user_id}'."
                        form_data = {}
                    except sqlite3.IntegrityError:
                        error = "User ID or Gmail is already registered."
                    finally:
                        conn.close()

    return render_template("register.html", error=error, message=message, form_data=form_data, otp_required=config.GMAIL_OTP_REQUIRED)


@app.route("/user-login", methods=["GET", "POST"])
def user_login():
    cleanup_closed_sessions()
    error = None
    if request.method == "POST":
        user_id = request.form.get("user_id", "").strip()
        password = request.form.get("password", "")
        captcha_input = request.form.get("captcha", "").strip()
        ip_addr = get_client_ip()
        lock_key = f"user:{user_id}:{ip_addr}"
        locked, lock_msg = is_account_locked(lock_key)

        if not user_id or not password or not captcha_input:
            error = "Please fill in all fields including the CAPTCHA."
        elif not verify_captcha_once(captcha_input):
            error = "Invalid or expired CAPTCHA code. Please try again."
        elif locked:
            error = lock_msg
        else:
            conn = get_db_connection()
            user = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
            if not user or not check_password_hash(user["password_hash"], password):
                record_failed_login(lock_key)
                record_login_history(conn, user_id, "user", "FAILED_LOGIN", ip_addr)
                conn.commit()
                conn.close()
                error = "Invalid User ID or Password."
            elif user["approval_status"] != "Approved":
                conn.close()
                error = f"Account cannot log in. Current status: {user['approval_status']}."
            else:
                active_session = conn.execute("SELECT id FROM login_sessions WHERE account_id=? AND role='user' AND is_active=1", (user_id,)).fetchone()
                if active_session:
                    conn.close()
                    error = "Error: This User ID is already logged in."
                elif config.GMAIL_OTP_REQUIRED:
                    conn.close()
                    ok, msg = create_and_send_otp(user["gmail"], purpose="login", ip_address=ip_addr)
                    if not ok:
                        error = msg
                    else:
                        clear_failed_logins(lock_key)
                        session["pending_login_user_id"] = user_id
                        session["pending_login_gmail"] = user["gmail"]
                        session["pending_login_name"] = user["full_name"]
                        return redirect(url_for("otp_verification"))
                else:
                    clear_failed_logins(lock_key)
                    now = now_ist().strftime("%Y-%m-%d %H:%M:%S")
                    token = str(uuid.uuid4())
                    try:
                        conn.execute("INSERT INTO login_sessions (account_id, role, session_token, ip_address, is_active, login_at, last_seen) VALUES (?, 'user', ?, ?, 1, ?, ?)", (user_id, token, ip_addr, now, now))
                        conn.execute("UPDATE users SET last_login=?, last_ip=?, is_active_session=1 WHERE user_id=?", (now, ip_addr, user_id))
                        record_login_history(conn, user_id, "user", "LOGIN", ip_addr)
                        conn.commit()
                        session["account_id"], session["role"], session["full_name"], session["session_token"] = user_id, "user", user["full_name"], token
                        return redirect(url_for("user_portal"))
                    except sqlite3.IntegrityError:
                        error = "Error: This User ID is already logged in."
                    finally:
                        conn.close()

    return render_template("user_login.html", captcha_question=generate_captcha(), error=error, message=None)


@app.route("/otp-verification", methods=["GET", "POST"])
def otp_verification():
    user_id, gmail = session.get("pending_login_user_id"), session.get("pending_login_gmail")
    if not user_id or not gmail:
        return redirect(url_for("user_login"))
    error, message = None, session.pop("otp_info_msg", None)
    masked_gmail = gmail[:3] + "***@" + gmail.split("@")[1]

    if request.method == "POST":
        ok, msg = verify_otp_code(gmail, request.form.get("otp", "").strip(), purpose="login")
        if not ok:
            error = msg
        else:
            conn = get_db_connection()
            now = now_ist().strftime("%Y-%m-%d %H:%M:%S")
            token = str(uuid.uuid4())
            ip_addr = get_client_ip()
            try:
                conn.execute("INSERT INTO login_sessions (account_id, role, session_token, ip_address, is_active, login_at, last_seen) VALUES (?, 'user', ?, ?, 1, ?, ?)", (user_id, token, ip_addr, now, now))
                conn.execute("UPDATE users SET last_login=?, last_ip=?, is_active_session=1 WHERE user_id=?", (now, ip_addr, user_id))
                record_login_history(conn, user_id, "user", "LOGIN", ip_addr)
                conn.commit()
            except sqlite3.IntegrityError:
                conn.close()
                session.pop("pending_login_user_id", None)
                return render_template("user_login.html", captcha_question=generate_captcha(), error="Error: This User ID is already logged in.", message=None)
            conn.close()
            full_name = session.pop("pending_login_name", user_id)
            session.pop("pending_login_user_id", None)
            session.pop("pending_login_gmail", None)
            session["account_id"], session["role"], session["full_name"], session["session_token"] = user_id, "user", full_name, token
            return redirect(url_for("user_portal"))

    return render_template("otp_verification.html", masked_gmail=masked_gmail, error=error, message=message)


@app.route("/resend-login-otp", methods=["POST"])
def resend_login_otp():
    gmail = session.get("pending_login_gmail")
    if not gmail:
        return redirect(url_for("user_login"))
    _, msg = create_and_send_otp(gmail, purpose="login", ip_address=get_client_ip())
    session["otp_info_msg"] = msg
    return redirect(url_for("otp_verification"))


@app.route("/admin-login", methods=["GET", "POST"])
def admin_login():
    cleanup_closed_sessions()
    error = None
    if request.method == "POST":
        admin_id = request.form.get("admin_id", "").strip()
        password = request.form.get("password", "")
        captcha_input = request.form.get("captcha", "").strip()
        ip_addr = get_client_ip()
        lock_key = f"admin:{admin_id}:{ip_addr}"
        locked, lock_msg = is_account_locked(lock_key)

        if not admin_id or not password or not captcha_input:
            error = "Please fill in all fields including the CAPTCHA."
        elif not verify_captcha_once(captcha_input):
            error = "Invalid or expired CAPTCHA code. Please try again."
        elif locked:
            error = lock_msg
        else:
            conn = get_db_connection()
            admin = conn.execute("SELECT * FROM admins WHERE admin_id = ? AND is_active = 1", (admin_id,)).fetchone()
            if not admin or not check_password_hash(admin["password_hash"], password):
                record_failed_login(lock_key)
                record_login_history(conn, admin_id, "admin", "FAILED_LOGIN", ip_addr)
                conn.commit()
                conn.close()
                error = "Invalid Admin ID or Password."
            else:
                clear_failed_logins(lock_key)
                now = now_ist().strftime("%Y-%m-%d %H:%M:%S")
                token = str(uuid.uuid4())
                conn.execute("INSERT INTO login_sessions (account_id, role, session_token, ip_address, is_active, login_at, last_seen) VALUES (?, 'admin', ?, ?, 1, ?, ?)", (admin_id, token, ip_addr, now, now))
                conn.execute("UPDATE admins SET last_login = ? WHERE admin_id = ?", (now, admin_id))
                record_login_history(conn, admin_id, "admin", "LOGIN", ip_addr)
                conn.commit()
                conn.close()
                session["account_id"], session["role"], session["admin_role"], session["full_name"], session["session_token"] = admin_id, "admin", admin["role"], admin["full_name"], token
                return redirect(url_for("admin_portal"))

    return render_template("admin_login.html", captcha_question=generate_captcha(), error=error, message=None)


@app.route("/user-portal")
def user_portal():
    user = get_active_user()
    if not user:
        return redirect(url_for("user_login"))
    conn = get_db_connection()
    application = conn.execute("SELECT * FROM applications WHERE user_id = ?", (user["user_id"],)).fetchone()
    doc_statuses = {r["doc_type"]: r["status"] for r in conn.execute("SELECT doc_type, status FROM document_verifications WHERE user_id = ?", (user["user_id"],)).fetchall()}
    notifications = conn.execute("SELECT * FROM notifications WHERE user_id = ? ORDER BY id DESC LIMIT 10", (user["user_id"],)).fetchall()
    conn.close()
    return render_template("user_dashboard.html", user=user, application=application, form_completed=is_application_form_completed(application), doc_statuses=doc_statuses, notifications=notifications, status_msg=session.pop("user_status_msg", None), error_msg=session.pop("user_error_msg", None))


@app.route("/change-password", methods=["POST"])
def change_password():
    user = get_active_user()
    if not user:
        return redirect(url_for("user_login"))
    cur, new, conf = request.form.get("current_password", ""), request.form.get("new_password", ""), request.form.get("confirm_password", "")
    if not check_password_hash(user["password_hash"], cur):
        session["user_error_msg"] = "Current password is incorrect."
    elif len(new) < 8:
        session["user_error_msg"] = "New password must be at least 8 characters."
    elif new != conf:
        session["user_error_msg"] = "New password and confirmation do not match."
    else:
        conn = get_db_connection()
        conn.execute("UPDATE users SET password_hash = ? WHERE user_id = ?", (generate_password_hash(new), user["user_id"]))
        conn.commit()
        conn.close()
        session["user_status_msg"] = "Your password has been updated successfully."
    return redirect(url_for("user_portal"))


@app.route("/application-form", methods=["GET", "POST"])
def application_form():
    user = get_active_user()
    if not user:
        return redirect(url_for("user_login"))
    conn = get_db_connection()
    existing = conn.execute("SELECT * FROM applications WHERE user_id = ?", (user["user_id"],)).fetchone()
    read_only = bool(existing and existing["status"] in ("Pending Verification", "Approved"))
    form_completed = is_application_form_completed(existing)
    error = session.pop("form_error_msg", None)
    saved_msg = "Step saved! Please complete the next step." if request.args.get("saved") == "1" else None
    try:
        active_step = max(0, min(4, int(request.args.get("step", 0))))
    except ValueError:
        active_step = 0

    step_cols = {
        0: ["full_name", "father_name", "mother_name", "dob", "caste_category", "address", "state", "district", "pin_code", "comm_address", "comm_state", "comm_district", "comm_pin_code"],
        1: ["student_id", "college_name", "hs_reg_no", "hs_roll_no"],
        2: ["student_religion", "father_religion", "mother_religion", "student_aadhaar", "father_aadhaar", "mother_aadhaar", "student_pan", "father_pan", "mother_pan"],
        3: ["student_ration_card", "father_ration_card", "mother_ration_card", "student_voter_id", "father_voter_id", "mother_voter_id"],
        4: ["bank_name", "branch_name", "bank_account_no", "ifsc_code"],
    }
    step_req = {
        0: step_cols[0], 1: step_cols[1], 2: step_cols[2],
        3: ["student_ration_card", "father_ration_card", "mother_ration_card", "father_voter_id", "mother_voter_id"],
        4: step_cols[4],
    }

    if request.method == "POST":
        if read_only:
            conn.close()
            session["user_error_msg"] = f"Application cannot be edited while status is '{existing['status']}'."
            return redirect(url_for("user_portal"))
        try:
            current_step = max(0, min(4, int(request.form.get("current_step", 0))))
        except ValueError:
            current_step = 0
        if not existing and current_step != 0:
            conn.close()
            session["form_error_msg"] = "Please complete Step 01 first."
            return redirect(url_for("application_form", step=0))

        active_step = current_step
        posted = {c: request.form.get(c, "").strip().upper() for c in step_cols[current_step]}
        if current_step == 0:
            posted["dob"] = request.form.get("dob", "").strip()
        merged = {k: ("" if v is None else v) for k, v in (decrypt_app_row(existing) if existing else {"full_name": user["full_name"].upper()}).items()}
        merged.update(posted)

        if not all(posted[k] for k in step_req[current_step]):
            error = f"Please fill in all required fields in Step 0{current_step + 1}."
        elif any(posted[k] == "NONE" for k in step_req[current_step]):
            error = "'NONE' is not allowed. Please enter real details in all required fields."
        elif current_step == 0 and posted["caste_category"] not in ALLOWED_CASTES:
            error = "Please select a valid Caste Category from the list."
        elif current_step == 0 and (not re.fullmatch(r"\d{4}-\d{2}-\d{2}", posted["dob"]) or not ("1950-01-01" <= posted["dob"] <= "2015-12-31")):
            error = "Please select a valid Date of Birth."
        elif current_step == 0 and (not re.fullmatch(r"\d{6}", posted["pin_code"]) or not re.fullmatch(r"\d{6}", posted["comm_pin_code"])):
            error = "Both Permanent and Communication PIN Codes must be exactly 6 digits."
        elif current_step == 2 and not all(re.fullmatch(r"\d{12}", posted[k]) for k in ["student_aadhaar", "father_aadhaar", "mother_aadhaar"]):
            error = "All Aadhaar Numbers (Student, Father, Mother) must be exactly 12 digits."
        elif current_step == 2 and not all(re.fullmatch(r"[A-Z]{5}[0-9]{4}[A-Z]", posted[k]) for k in ["student_pan", "father_pan", "mother_pan"]):
            error = "All PAN Card Numbers must be in valid 10-character format (e.g., ABCDE1234F)."
        elif current_step == 4 and not re.fullmatch(r"\d{6,20}", posted["bank_account_no"]):
            error = "Bank Account Number must be 6 to 20 digits."
        elif current_step == 4 and not re.fullmatch(r"[A-Z]{4}0[A-Z0-9]{6}", posted["ifsc_code"]):
            error = "IFSC Code must be 11 characters (e.g., SBIN0001234)."
        else:
            if existing:
                db_posted = {k: (encrypt_val(v) if k in SENSITIVE_APP_COLS else v) for k, v in posted.items()}
                set_clause = ", ".join(f"{c} = ?" for c in step_cols[current_step])
                conn.execute(f"UPDATE applications SET {set_clause} WHERE user_id = ?", tuple([db_posted[c] for c in step_cols[current_step]] + [user["user_id"]]))
            else:
                ref_no = f"NEX-{now_ist().year}-{uuid.uuid4().hex[:8].upper()}"
                conn.execute(
                    "INSERT INTO applications (user_id, reference_number, full_name, father_name, mother_name, hs_reg_no, hs_roll_no, dob, caste_category, student_id, college_name, address, state, district, pin_code, comm_address, comm_state, comm_district, comm_pin_code, status) VALUES (?, ?, ?, ?, ?, '', '', ?, ?, '', '', ?, ?, ?, ?, ?, ?, ?, ?, 'Draft')",
                    (user["user_id"], ref_no, posted["full_name"], posted["father_name"], posted["mother_name"], posted["dob"], posted["caste_category"], posted["address"], posted["state"], posted["district"], posted["pin_code"], posted["comm_address"], posted["comm_state"], posted["comm_district"], posted["comm_pin_code"]),
                )
            conn.commit()
            updated_row = conn.execute("SELECT * FROM applications WHERE user_id = ?", (user["user_id"],)).fetchone()
            conn.close()
            if current_step < 4:
                return redirect(url_for("application_form", step=current_step + 1, saved=1))
            if is_application_form_completed(updated_row):
                return redirect(url_for("document_upload"))
            session["form_error_msg"] = "Please complete all earlier steps before proceeding."
            return redirect(url_for("application_form", step=0))

        conn.close()
        return render_template("application_form.html", form_data=merged, form_completed=form_completed, read_only=read_only, error=error, saved_msg=None, active_step=active_step)

    form_data = {k: ("" if v is None else v) for k, v in (decrypt_app_row(existing) if existing else {"full_name": user["full_name"].upper()}).items()}
    conn.close()
    return render_template("application_form.html", form_data=form_data, form_completed=form_completed, read_only=read_only, error=error, saved_msg=saved_msg, active_step=active_step)


@app.route("/document-upload", methods=["GET", "POST"])
def document_upload():
    user = get_active_user()
    if not user:
        return redirect(url_for("user_login"))
    conn = get_db_connection()
    application = conn.execute("SELECT * FROM applications WHERE user_id = ?", (user["user_id"],)).fetchone()
    if not is_application_form_completed(application):
        conn.close()
        session["form_error_msg"] = "Please complete all required fields in the Application Form first to unlock Document Upload."
        return redirect(url_for("application_form"))
    if application["status"] in ("Pending Verification", "Approved"):
        conn.close()
        session["user_error_msg"] = f"Documents are locked while application status is '{application['status']}'."
        return redirect(url_for("user_portal"))

    error, success = None, None
    if request.method == "POST":
        doc_type = request.form.get("doc_type", "").strip()
        file = request.files.get("document_file")
        existing_verif = conn.execute("SELECT status FROM document_verifications WHERE user_id=? AND doc_type=?", (user["user_id"], doc_type)).fetchone()

        if doc_type not in ALLOWED_DOC_TYPES:
            error = "Invalid document type selected."
        elif existing_verif and existing_verif["status"] == "Verified":
            error = f"{doc_type} is already Verified by Admin and cannot be replaced."
        elif not file or not file.filename or not file.filename.lower().endswith(".pdf"):
            error = "Only PDF (.pdf) files are allowed."
        else:
            file_bytes = file.read()
            file_size = len(file_bytes)
            if file_size == 0 or file_size > MAX_PDF_BYTES or not file_bytes.startswith(b"%PDF-"):
                error = "Invalid PDF or file exceeds 400 KB limit."
            else:
                base_uploads = os.path.realpath(config.UPLOAD_FOLDER)
                user_dir = os.path.realpath(os.path.join(base_uploads, user["user_id"]))
                if not user_dir.startswith(base_uploads + os.sep):
                    conn.close()
                    return "Invalid upload path.", 400
                os.makedirs(user_dir, exist_ok=True)
                old_doc = conn.execute("SELECT stored_filename FROM uploaded_documents WHERE user_id=? AND doc_type=?", (user["user_id"], doc_type)).fetchone()
                if old_doc:
                    old_path = os.path.realpath(os.path.join(user_dir, old_doc["stored_filename"]))
                    if old_path.startswith(user_dir + os.sep) and os.path.exists(old_path):
                        try:
                            os.remove(old_path)
                        except OSError:
                            pass
                stored_filename = f"{doc_type.lower().replace(' ', '_')}_{uuid.uuid4().hex[:8]}.pdf"
                with open(os.path.join(user_dir, stored_filename), "wb") as f:
                    f.write(file_bytes)
                now = now_ist().strftime("%Y-%m-%d %H:%M:%S")
                conn.execute("DELETE FROM uploaded_documents WHERE user_id=? AND doc_type=?", (user["user_id"], doc_type))
                conn.execute("INSERT INTO uploaded_documents (user_id, doc_type, stored_filename, original_filename, file_size, uploaded_at) VALUES (?, ?, ?, ?, ?, ?)", (user["user_id"], doc_type, stored_filename, secure_filename(file.filename), file_size, now))
                conn.execute("INSERT INTO document_verifications (user_id, doc_type, status) VALUES (?, ?, 'Submitted') ON CONFLICT(user_id, doc_type) DO UPDATE SET status='Submitted', rejection_reason=NULL", (user["user_id"], doc_type))
                conn.commit()
                success = f"{doc_type} uploaded successfully ({file_size / 1024:.1f} KB)!"

    uploaded_map = {r["doc_type"]: r for r in conn.execute("SELECT * FROM uploaded_documents WHERE user_id = ?", (user["user_id"],)).fetchall()}
    verif_map = {r["doc_type"]: r["status"] for r in conn.execute("SELECT doc_type, status FROM document_verifications WHERE user_id = ?", (user["user_id"],)).fetchall()}
    conn.close()

    required_docs = get_required_docs_for_caste(application["caste_category"])
    doc_list = [{"name": d, "required": d in required_docs, "uploaded": uploaded_map.get(d), "status": verif_map.get(d, "Not Uploaded")} for d in ALLOWED_DOC_TYPES]
    all_ready = all(d in uploaded_map and verif_map.get(d) in ("Submitted", "Verified") for d in required_docs)
    return render_template("document_upload.html", application=application, doc_list=doc_list, all_required_uploaded=all_ready, error=error, success=success)


@app.route("/submit-application", methods=["POST"])
def submit_application():
    user = get_active_user()
    if not user:
        return redirect(url_for("user_login"))
    conn = get_db_connection()
    application = conn.execute("SELECT * FROM applications WHERE user_id = ?", (user["user_id"],)).fetchone()
    if not is_application_form_completed(application):
        conn.close()
        return redirect(url_for("application_form"))
    if application["status"] in ("Pending Verification", "Approved"):
        conn.close()
        session["user_error_msg"] = f"Application is already '{application['status']}'."
        return redirect(url_for("user_portal"))

    required_docs = get_required_docs_for_caste(application["caste_category"])
    uploaded_types = {r["doc_type"] for r in conn.execute("SELECT doc_type FROM uploaded_documents WHERE user_id = ?", (user["user_id"],)).fetchall()}
    verif_map = {r["doc_type"]: r["status"] for r in conn.execute("SELECT doc_type, status FROM document_verifications WHERE user_id = ?", (user["user_id"],)).fetchall()}
    if not all(d in uploaded_types and verif_map.get(d) in ("Submitted", "Verified") for d in required_docs):
        conn.close()
        return redirect(url_for("document_upload"))

    now = now_ist().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute("UPDATE applications SET status='Pending Verification', submitted_at=?, rejection_reason=NULL WHERE user_id=?", (now, user["user_id"]))
    conn.execute("UPDATE users SET application_status='Pending Verification' WHERE user_id=?", (user["user_id"],))
    msg_text = f"Your application ({application['reference_number']}) and documents have been submitted and are Pending Verification."
    sent_ok = safe_send_email(user["gmail"], "NEXCAMPUS - Application Submitted", msg_text)
    conn.execute("INSERT INTO notifications (user_id, channel, recipient, subject, message, status, created_at) VALUES (?, 'PORTAL', ?, 'Application Submitted', ?, ?, ?)", (user["user_id"], user["gmail"], msg_text, "SENT" if sent_ok else "FAILED", now))
    conn.commit()
    conn.close()
    session["user_status_msg"] = msg_text
    return redirect(url_for("user_portal"))


@app.route("/download-application")
def download_application():
    user = get_active_user()
    if not user:
        return redirect(url_for("user_login"))
    conn = get_db_connection()
    application = conn.execute("SELECT * FROM applications WHERE user_id = ?", (user["user_id"],)).fetchone()
    if not application or application["status"] == "Draft":
        conn.close()
        session["user_error_msg"] = "Please submit your application before downloading the PDF."
        return redirect(url_for("user_portal"))
    doc_statuses = {r["doc_type"]: r["status"] for r in conn.execute("SELECT doc_type, status FROM document_verifications WHERE user_id = ?", (user["user_id"],)).fetchall()}
    pdf_path = generate_application_pdf(user, decrypt_app_row(application), doc_statuses, ALLOWED_DOC_TYPES, approved_mode=False)
    conn.execute("INSERT INTO generated_pdfs (user_id, pdf_type, file_path, generated_at) VALUES (?, 'APPLICATION_RECEIPT', ?, ?)", (user["user_id"], pdf_path, now_ist().strftime("%Y-%m-%d %H:%M:%S")))
    conn.commit()
    conn.close()
    return send_file(pdf_path, as_attachment=True, download_name=os.path.basename(pdf_path))


@app.route("/download-approved-application")
def download_approved_application():
    user = get_active_user()
    if not user:
        return redirect(url_for("user_login"))
    conn = get_db_connection()
    application = conn.execute("SELECT * FROM applications WHERE user_id = ?", (user["user_id"],)).fetchone()
    if not application or application["status"] != "Approved":
        conn.close()
        session["user_error_msg"] = "Approved Application PDF is available only after complete Admin approval."
        return redirect(url_for("user_portal"))
    doc_statuses = {r["doc_type"]: r["status"] for r in conn.execute("SELECT doc_type, status FROM document_verifications WHERE user_id = ?", (user["user_id"],)).fetchall()}
    pdf_path = generate_application_pdf(user, decrypt_app_row(application), doc_statuses, ALLOWED_DOC_TYPES, approved_mode=True)
    conn.execute("INSERT INTO generated_pdfs (user_id, pdf_type, file_path, generated_at) VALUES (?, 'APPROVED_APPLICATION', ?, ?)", (user["user_id"], pdf_path, now_ist().strftime("%Y-%m-%d %H:%M:%S")))
    conn.commit()
    conn.close()
    return send_file(pdf_path, as_attachment=True, download_name=os.path.basename(pdf_path))


@app.route("/admin-portal")
def admin_portal():
    admin = get_active_admin()
    if not admin:
        return redirect(url_for("admin_login"))
    search, app_filter = request.args.get("search", "").strip(), request.args.get("status", "").strip()
    conn = get_db_connection()
    query = "SELECT u.*, a.reference_number, a.status AS live_app_status FROM users u LEFT JOIN applications a ON u.user_id = a.user_id WHERE 1=1"
    params = []
    if search:
        lt = f"%{search}%"
        query += " AND (u.full_name LIKE ? OR u.user_id LIKE ? OR u.phone LIKE ? OR u.gmail LIKE ? OR IFNULL(a.reference_number, '') LIKE ?)"
        params.extend([lt, lt, lt, lt, lt])
    if app_filter:
        query += " AND COALESCE(a.status, u.application_status) = ?"
        params.append(app_filter)
    users = conn.execute(query + " ORDER BY u.id DESC", tuple(params)).fetchall()
    admins = conn.execute("SELECT admin_id, full_name, role, last_login, last_logout FROM admins ORDER BY id ASC").fetchall()
    history_logs = conn.execute("SELECT * FROM login_history ORDER BY id DESC LIMIT 25").fetchall()
    stats = {
        "total_users": conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"],
        "approved_users": conn.execute("SELECT COUNT(*) AS c FROM users WHERE approval_status = 'Approved'").fetchone()["c"],
        "pending_apps": conn.execute("SELECT COUNT(*) AS c FROM applications WHERE status = 'Pending Verification'").fetchone()["c"],
        "approved_apps": conn.execute("SELECT COUNT(*) AS c FROM applications WHERE status = 'Approved'").fetchone()["c"],
        "blocked_users": conn.execute("SELECT COUNT(*) AS c FROM users WHERE approval_status IN ('Suspended', 'Rejected')").fetchone()["c"],
        "active_sessions": conn.execute("SELECT COUNT(*) AS c FROM login_sessions WHERE role = 'user' AND is_active = 1").fetchone()["c"],
    }
    conn.close()
    return render_template("admin_dashboard.html", admin_id=admin["admin_id"], admin_role=admin["role"], full_name=admin["full_name"], users=users, admins=admins, history_logs=history_logs, stats=stats, search=search, app_filter=app_filter, status_msg=session.pop("admin_status_msg", None), error_msg=session.pop("admin_error_msg", None))


@app.route("/admin/download-backup")
def admin_download_backup():
    admin = get_active_admin()
    if not admin:
        return redirect(url_for("admin_login"))
    if admin["role"] != "primary":
        session["admin_error_msg"] = "Only the Primary Admin can download database backups."
        return redirect(url_for("admin_portal"))
    os.makedirs(config.BACKUP_FOLDER, exist_ok=True)
    ts = now_ist().strftime("%Y%m%d_%H%M%S")
    backup_path = os.path.join(config.BACKUP_FOLDER, f"nexcampus_backup_{ts}.db")
    src = sqlite3.connect(config.DATABASE_PATH)
    dst = sqlite3.connect(backup_path)
    src.backup(dst)
    dst.close()
    src.close()
    old_backups = sorted([f for f in os.listdir(config.BACKUP_FOLDER) if f.endswith(".db")], reverse=True)[5:]
    for old in old_backups:
        try:
            os.remove(os.path.join(config.BACKUP_FOLDER, old))
        except OSError:
            pass
    return send_file(backup_path, as_attachment=True, download_name=f"nexcampus_backup_{ts}.db")


@app.route("/admin/create-backup", methods=["POST"])
def admin_create_backup():
    admin = get_active_admin()
    if not admin or admin["role"] != "primary":
        return redirect(url_for("admin_login"))
    new_id, full_name, password = request.form.get("admin_id", "").strip(), request.form.get("full_name", "").strip(), request.form.get("password", "")
    conn = get_db_connection()
    if conn.execute("SELECT COUNT(*) AS c FROM admins").fetchone()["c"] >= 2:
        conn.close()
        session["admin_error_msg"] = "Maximum limit of 2 Admin accounts reached."
        return redirect(url_for("admin_portal"))
    if not re.fullmatch(r"[A-Za-z0-9_]{4,30}", new_id) or not full_name or len(password) < 8:
        conn.close()
        session["admin_error_msg"] = "Provide valid Admin ID (4-30 alphanumeric/underscore), Full Name, and Password (min 8 chars)."
        return redirect(url_for("admin_portal"))
    try:
        conn.execute("INSERT INTO admins (admin_id, full_name, password_hash, role, created_at) VALUES (?, ?, ?, 'backup', ?)", (new_id, full_name, generate_password_hash(password), now_ist().strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()
        session["admin_status_msg"] = f"Backup Admin '{new_id}' created."
    except sqlite3.IntegrityError:
        session["admin_error_msg"] = "Admin ID already exists."
    finally:
        conn.close()
    return redirect(url_for("admin_portal"))


@app.route("/admin/application/<user_id>")
def admin_review_application(user_id):
    admin = get_active_admin()
    if not admin:
        return redirect(url_for("admin_login"))
    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
    if not user:
        conn.close()
        return redirect(url_for("admin_portal"))
    application = conn.execute("SELECT * FROM applications WHERE user_id = ?", (user_id,)).fetchone()
    uploaded_map = {r["doc_type"]: r for r in conn.execute("SELECT * FROM uploaded_documents WHERE user_id = ?", (user_id,)).fetchall()}
    verif_map = {r["doc_type"]: r["status"] for r in conn.execute("SELECT doc_type, status FROM document_verifications WHERE user_id = ?", (user_id,)).fetchall()}
    conn.close()
    required_docs = get_required_docs_for_caste(application["caste_category"]) if application else []
    doc_items = [{"name": d, "required": d in required_docs, "uploaded": uploaded_map.get(d), "status": verif_map.get(d, "Not Uploaded")} for d in ALLOWED_DOC_TYPES]
    all_required_verified = bool(application) and all(verif_map.get(d) == "Verified" for d in required_docs)
    return render_template("admin_application_review.html", user=user, application=decrypt_app_row(application), doc_items=doc_items, all_required_verified=all_required_verified, status_msg=session.pop("admin_review_msg", None), error_msg=session.pop("admin_error_msg", None))


@app.route("/admin/view-document/<user_id>/<doc_type>")
def admin_view_document(user_id, doc_type):
    admin = get_active_admin()
    if not admin:
        return redirect(url_for("admin_login"))
    conn = get_db_connection()
    doc = conn.execute("SELECT stored_filename, original_filename FROM uploaded_documents WHERE user_id = ? AND doc_type = ?", (user_id, doc_type)).fetchone()
    conn.close()
    if not doc:
        return "Document not found.", 404
    base_uploads = os.path.realpath(config.UPLOAD_FOLDER)
    file_path = os.path.realpath(os.path.join(base_uploads, user_id, doc["stored_filename"]))
    if not file_path.startswith(base_uploads + os.sep) or not os.path.exists(file_path):
        return "File not found.", 404
    resp = make_response(send_file(file_path, as_attachment=True, download_name=doc["original_filename"] or doc["stored_filename"]))
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@app.route("/admin/verify-document/<user_id>", methods=["POST"])
def admin_verify_document(user_id):
    admin = get_active_admin()
    if not admin:
        return redirect(url_for("admin_login"))
    doc_type, decision, reason = request.form.get("doc_type", "").strip(), request.form.get("decision", "").strip(), request.form.get("reason", "").strip()
    now = now_ist().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
    uploaded = conn.execute("SELECT id FROM uploaded_documents WHERE user_id = ? AND doc_type = ?", (user_id, doc_type)).fetchone()
    if not user or doc_type not in ALLOWED_DOC_TYPES or decision not in ("Verified", "Rejected") or not uploaded:
        conn.close()
        session["admin_error_msg"] = "Cannot verify: user or uploaded document does not exist."
        return redirect(url_for("admin_review_application", user_id=user_id))

    conn.execute(
        "INSERT INTO document_verifications (user_id, doc_type, status, rejection_reason, verified_by, verified_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(user_id, doc_type) DO UPDATE SET status=excluded.status, rejection_reason=excluded.rejection_reason, verified_by=excluded.verified_by, verified_at=excluded.verified_at",
        (user_id, doc_type, decision, reason if decision == "Rejected" else None, admin["admin_id"], now),
    )
    msg_text = None
    if decision == "Rejected":
        full_reason = f"Document rejected: {doc_type}. {reason or 'Please re-upload a clear PDF.'}"
        conn.execute("UPDATE applications SET status='Rejected', rejection_reason=? WHERE user_id=? AND status IN ('Pending Verification', 'Approved')", (full_reason, user_id))
        conn.execute("UPDATE users SET application_status='Rejected' WHERE user_id=?", (user_id,))
        msg_text = f"Your document '{doc_type}' was rejected. Reason: {reason or 'Please re-upload a clear PDF.'}"
        sent_ok = safe_send_email(user["gmail"], "NEXCAMPUS - Document Rejected", msg_text)
        conn.execute("INSERT INTO notifications (user_id, channel, recipient, subject, message, status, created_at) VALUES (?, 'PORTAL', ?, 'Document Rejected', ?, ?, ?)", (user_id, user["gmail"], msg_text, "SENT" if sent_ok else "FAILED", now))
    conn.commit()
    conn.close()
    session["admin_review_msg"] = f"{doc_type} marked as {decision}."
    return redirect(url_for("admin_review_application", user_id=user_id))


@app.route("/admin/application-decision/<user_id>", methods=["POST"])
def admin_application_decision(user_id):
    admin = get_active_admin()
    if not admin:
        return redirect(url_for("admin_login"))
    decision, reason = request.form.get("decision", "").strip(), request.form.get("rejection_reason", "").strip()
    now = now_ist().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
    application = conn.execute("SELECT * FROM applications WHERE user_id = ?", (user_id,)).fetchone()
    if not user or not application:
        conn.close()
        return redirect(url_for("admin_portal"))
    if application["status"] != "Pending Verification":
        conn.close()
        session["admin_error_msg"] = f"Cannot make final decision while application status is '{application['status']}'."
        return redirect(url_for("admin_review_application", user_id=user_id))

    if decision == "Approved":
        req_docs = get_required_docs_for_caste(application["caste_category"])
        verif_map = {r["doc_type"]: r["status"] for r in conn.execute("SELECT doc_type, status FROM document_verifications WHERE user_id = ?", (user_id,)).fetchall()}
        if not all(verif_map.get(d) == "Verified" for d in req_docs):
            conn.close()
            session["admin_error_msg"] = "Cannot approve yet: all required documents must be verified first."
            return redirect(url_for("admin_review_application", user_id=user_id))
        conn.execute("UPDATE applications SET status='Approved', approved_at=?, approved_by=?, rejection_reason=NULL WHERE user_id=?", (now, admin["admin_id"], user_id))
        conn.execute("UPDATE users SET application_status='Approved' WHERE user_id=?", (user_id,))
        conn.execute("INSERT INTO application_approvals (user_id, reference_number, approved_by, approved_at, remarks) VALUES (?, ?, ?, ?, 'Complete verification passed')", (user_id, application["reference_number"], admin["admin_id"], now))
        msg_text = "Congratulations! Your NEXCAMPUS application has been successfully verified and approved."
        sent_ok = safe_send_email(user["gmail"], "NEXCAMPUS - Application Approved!", msg_text)
        conn.execute("INSERT INTO notifications (user_id, channel, recipient, subject, message, status, created_at) VALUES (?, 'PORTAL', ?, 'Application Approved', ?, ?, ?)", (user_id, user["gmail"], msg_text, "SENT" if sent_ok else "FAILED", now))
        conn.commit()
        conn.close()
        session["admin_review_msg"] = "Application Approved! Final Approved PDF is now unlocked for the student."
    elif decision == "Rejected":
        if not reason:
            conn.close()
            session["admin_error_msg"] = "Please provide a rejection reason."
            return redirect(url_for("admin_review_application", user_id=user_id))
        conn.execute("UPDATE applications SET status='Rejected', rejection_reason=? WHERE user_id=?", (reason, user_id))
        conn.execute("UPDATE users SET application_status='Rejected' WHERE user_id=?", (user_id,))
        msg_text = f"Your NEXCAMPUS application was rejected. Reason: {reason}"
        sent_ok = safe_send_email(user["gmail"], "NEXCAMPUS - Application Update", msg_text)
        conn.execute("INSERT INTO notifications (user_id, channel, recipient, subject, message, status, created_at) VALUES (?, 'PORTAL', ?, 'Application Rejected', ?, ?, ?)", (user_id, user["gmail"], msg_text, "SENT" if sent_ok else "FAILED", now))
        conn.commit()
        conn.close()
        session["admin_review_msg"] = "Application marked as Rejected with reason."
    else:
        conn.close()

    return redirect(url_for("admin_review_application", user_id=user_id))


@app.route("/admin/user-action/<user_id>", methods=["POST"])
def admin_user_action(user_id):
    admin = get_active_admin()
    if not admin:
        return redirect(url_for("admin_login"))
    action = request.form.get("action", "")
    now = now_ist().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db_connection()
    target = conn.execute("SELECT user_id FROM users WHERE user_id = ?", (user_id,)).fetchone()
    if not target:
        conn.close()
        session["admin_error_msg"] = f"User '{user_id}' not found."
        return redirect(url_for("admin_portal"))

    if action == "approve":
        conn.execute("UPDATE users SET approval_status = 'Approved' WHERE user_id = ?", (user_id,))
        conn.execute("UPDATE registrations SET status='Approved', reviewed_by=?, reviewed_at=? WHERE user_id=?", (admin["admin_id"], now, user_id))
        session["admin_status_msg"] = f"User '{user_id}' has been approved."
    elif action in ("suspend", "reject"):
        st = "Suspended" if action == "suspend" else "Rejected"
        conn.execute("UPDATE users SET approval_status=?, is_active_session=0 WHERE user_id=?", (st, user_id))
        conn.execute("UPDATE registrations SET status=?, reviewed_by=?, reviewed_at=? WHERE user_id=?", (st, admin["admin_id"], now, user_id))
        conn.execute("UPDATE login_sessions SET is_active=0, logout_at=? WHERE account_id=? AND role='user' AND is_active=1", (now, user_id))
        session["admin_status_msg"] = f"User '{user_id}' has been {st.lower()} and logged out."
    elif action == "terminate_session":
        conn.execute("UPDATE users SET is_active_session=0 WHERE user_id=?", (user_id,))
        conn.execute("UPDATE login_sessions SET is_active=0, logout_at=? WHERE account_id=? AND role='user' AND is_active=1", (now, user_id))
        record_login_history(conn, user_id, "user", "FORCE_LOGOUT_BY_ADMIN", get_client_ip())
        session["admin_status_msg"] = f"Active session for '{user_id}' was terminated."
    elif action == "reset_password":
        new_pw = request.form.get("new_password", "")
        if len(new_pw) < 8:
            session["admin_error_msg"] = "New password must be at least 8 characters."
        else:
            conn.execute("UPDATE users SET password_hash=?, is_active_session=0 WHERE user_id=?", (generate_password_hash(new_pw), user_id))
            conn.execute("UPDATE login_sessions SET is_active=0, logout_at=? WHERE account_id=? AND role='user' AND is_active=1", (now, user_id))
            session["admin_status_msg"] = f"Password reset for '{user_id}' and active sessions ended."
    elif action == "delete":
        for row in conn.execute("SELECT file_path FROM generated_pdfs WHERE user_id = ?", (user_id,)).fetchall():
            if row["file_path"] and os.path.exists(row["file_path"]):
                try:
                    os.remove(row["file_path"])
                except OSError:
                    pass
        user_dir = os.path.realpath(os.path.join(config.UPLOAD_FOLDER, user_id))
        if user_dir.startswith(os.path.realpath(config.UPLOAD_FOLDER) + os.sep) and os.path.exists(user_dir):
            shutil.rmtree(user_dir, ignore_errors=True)
        for tbl in ["document_verifications", "uploaded_documents", "generated_pdfs", "applications", "notifications", "registrations", "users"]:
            conn.execute(f"DELETE FROM {tbl} WHERE user_id = ?", (user_id,))
        conn.execute("DELETE FROM login_sessions WHERE account_id = ? AND role = 'user'", (user_id,))
        conn.execute("DELETE FROM login_attempts WHERE account_id LIKE ?", (f"user:{user_id}:%",))
        session["admin_status_msg"] = f"User '{user_id}' and uploaded files were deleted (audit history retained)."
    else:
        session["admin_error_msg"] = "Unknown action."

    conn.commit()
    conn.close()
    return redirect(url_for("admin_portal"))


@app.route("/logout", methods=["POST"])
def logout():
    account_id, role, token = session.get("account_id"), session.get("role"), session.get("session_token")
    if account_id and token:
        conn = get_db_connection()
        now = now_ist().strftime("%Y-%m-%d %H:%M:%S")
        conn.execute("UPDATE login_sessions SET is_active=0, logout_at=? WHERE session_token=?", (now, token))
        if role == "user":
            conn.execute("UPDATE users SET last_logout=?, is_active_session=0 WHERE user_id=?", (now, account_id))
        elif role == "admin":
            conn.execute("UPDATE admins SET last_logout=? WHERE admin_id=?", (now, account_id))
        record_login_history(conn, account_id, role, "LOGOUT", get_client_ip())
        conn.commit()
        conn.close()
    session.clear()
    return redirect(url_for("home"))


if __name__ == "__main__":
    app.run(debug=False, host="127.0.0.1", port=5000)
