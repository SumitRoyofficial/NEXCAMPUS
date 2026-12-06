import hashlib
import hmac
import logging
import re
import secrets
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
import requests
import config
from database import get_db_connection

IST = ZoneInfo("Asia/Kolkata")
logger = logging.getLogger(__name__)

if config.EMAIL_MODE != "live":
    logger.warning("SECURITY/CONFIG WARNING: EMAIL_MODE is '%s' (not 'live'). OTPs are NOT being emailed!", config.EMAIL_MODE)
    print(f"*** WARNING: EMAIL_MODE='{config.EMAIL_MODE}' — OTP emails will NOT be sent! ***")

def now_ist():
    return datetime.now(IST)

def normalize_gmail(email: str) -> str:
    email = (email or "").strip().lower()
    if "@" not in email:
        return email
    local, domain = email.split("@", 1)
    if domain in ("gmail.com", "googlemail.com"):
        local = local.split("+", 1)[0].replace(".", "")
        domain = "gmail.com"
    return f"{local}@{domain}"

def is_valid_gmail(email: str) -> bool:
    return bool(re.fullmatch(r"[a-z0-9]{6,30}@gmail\.com", normalize_gmail(email)))

def _hash_otp(target: str, otp_code: str) -> str:
    key = config.SECRET_KEY.encode("utf-8")
    msg = f"{normalize_gmail(target)}:{otp_code}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()

def send_gmail_message(to_email: str, subject: str, body_text: str):
    if config.EMAIL_MODE == "terminal":
        print(f"[TERMINAL EMAIL] To: {to_email} | Subject: {subject}\n{body_text}")
        return True, "Email logged in terminal mode."
    if not config.BREVO_API_KEY or not config.BREVO_SENDER_EMAIL:
        logger.error("Missing BREVO_API_KEY or BREVO_SENDER_EMAIL in config.")
        return False, "Email service is not configured."
    try:
        resp = requests.post(
            "https://api.brevo.com/v3/smtp/email",
            headers={"api-key": config.BREVO_API_KEY, "Content-Type": "application/json"},
            json={
                "sender": {"name": "NEXCAMPUS Portal", "email": config.BREVO_SENDER_EMAIL},
                "to": [{"email": to_email}],
                "subject": subject,
                "textContent": body_text,
            },
            timeout=15,
        )
        if resp.status_code in (200, 201, 202):
            return True, "Email sent."
        logger.error("Brevo API error (%s): %s", resp.status_code, resp.text)
        return False, "Could not send email right now. Please try again."
    except Exception as exc:
        logger.exception("Brevo API exception: %s", exc)
        return False, "Could not send email right now. Please try again."

def safe_send_email(to_email: str, subject: str, body_text: str) -> bool:
    ok, _ = send_gmail_message(to_email, subject, body_text)
    return ok

def send_gmail_otp(to_email: str, otp_code: str, purpose: str):
    label = "Login Verification" if purpose == "login" else "Registration Verification"
    subject = f"NEXCAMPUS {label} OTP"
    body = (
        f"Your NEXCAMPUS {label} OTP is: {otp_code}\n\n"
        "This code is valid for 10 minutes. Do not share it with anyone."
    )
    return send_gmail_message(to_email, subject, body)

def create_and_send_otp(target: str, purpose: str = "registration", ip_address: str = None):
    normalized = normalize_gmail(target)
    if not is_valid_gmail(normalized):
        return False, "Enter a valid @gmail.com address."

    now = now_ist()
    now_str = now.strftime("%Y-%m-%d %H:%M:%S")
    one_hour_ago = (now - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
    cooldown_cutoff = (now - timedelta(seconds=30)).strftime("%Y-%m-%d %H:%M:%S")
    expires_str = (now + timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S")
    hourly_limit = 10 if purpose == "login" else 5

    conn = get_db_connection()
    otp_id = None
    rate_id = None
    try:
        conn.execute("BEGIN IMMEDIATE")
        recent = conn.execute(
            "SELECT id FROM otp_verifications WHERE target=? AND otp_type=? AND created_at > ? ORDER BY id DESC LIMIT 1",
            (normalized, purpose, cooldown_cutoff),
        ).fetchone()
        if recent:
            conn.rollback()
            return False, "Please wait 30 seconds before requesting another OTP."

        addr_count = conn.execute(
            "SELECT COUNT(*) FROM otp_rate_limits WHERE target=? AND created_at > ?",
            (normalized, one_hour_ago),
        ).fetchone()[0]
        if addr_count >= hourly_limit:
            conn.rollback()
            return False, "Too many OTP requests for this Gmail. Please try again later."

        if ip_address:
            ip_count = conn.execute(
                "SELECT COUNT(*) FROM otp_rate_limits WHERE ip_address=? AND created_at > ?",
                (ip_address, one_hour_ago),
            ).fetchone()[0]
            if ip_count >= 60:
                conn.rollback()
                return False, "Too many OTP requests from this network. Please try again later."

        otp_code = f"{secrets.randbelow(1_000_000):06d}"
        otp_hash = _hash_otp(normalized, otp_code)
        cur_otp = conn.execute(
            "INSERT INTO otp_verifications (target, otp_type, otp_hash, expires_at, is_used, fail_count, created_at) "
            "VALUES (?, ?, ?, ?, 0, 0, ?)",
            (normalized, purpose, otp_hash, expires_str, now_str),
        )
        otp_id = cur_otp.lastrowid
        cur_rate = conn.execute(
            "INSERT INTO otp_rate_limits (target, ip_address, created_at) VALUES (?, ?, ?)",
            (normalized, ip_address or "", now_str),
        )
        rate_id = cur_rate.lastrowid
        conn.commit()
    except Exception:
        conn.rollback()
        conn.close()
        raise

    sent, msg = send_gmail_otp(target.strip(), otp_code, purpose)
    if not sent:
        try:
            conn.execute("DELETE FROM otp_verifications WHERE id=?", (otp_id,))
            if rate_id:
                conn.execute("DELETE FROM otp_rate_limits WHERE id=?", (rate_id,))
            conn.commit()
        finally:
            conn.close()
        return False, "Could not send OTP right now. Please try again."

    try:
        conn.execute(
            "UPDATE otp_verifications SET is_used=1 WHERE target=? AND otp_type=? AND id!=? AND is_used=0",
            (normalized, purpose, otp_id),
        )
        conn.commit()
    finally:
        conn.close()
    return True, "OTP sent to your Gmail address."

def verify_otp_code(target: str, otp_code: str, purpose: str = "registration"):
    normalized = normalize_gmail(target)
    if not is_valid_gmail(normalized):
        return False, "Enter a valid @gmail.com address."
    code = (otp_code or "").strip()
    if not re.fullmatch(r"\d{6}", code):
        return False, "Please enter a valid 6-digit OTP."

    now_str = now_ist().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db_connection()
    try:
        record = conn.execute(
            "SELECT * FROM otp_verifications WHERE target=? AND otp_type=? AND is_used=0 ORDER BY id DESC LIMIT 1",
            (normalized, purpose),
        ).fetchone()
        if not record:
            return False, "No active OTP found. Please request a new OTP."
        if record["expires_at"] < now_str:
            conn.execute("UPDATE otp_verifications SET is_used=1 WHERE id=?", (record["id"],))
            conn.commit()
            return False, "OTP has expired. Please request a new OTP."

        cur_fail = conn.execute(
            "UPDATE otp_verifications SET fail_count = fail_count + 1 WHERE id=? AND is_used=0 AND fail_count < 5",
            (record["id"],),
        )
        if cur_fail.rowcount != 1:
            conn.execute("UPDATE otp_verifications SET is_used=1 WHERE id=?", (record["id"],))
            conn.commit()
            return False, "Too many failed attempts. Please request a new OTP."

        expected = _hash_otp(normalized, code)
        if not hmac.compare_digest(record["otp_hash"], expected):
            updated = conn.execute("SELECT fail_count FROM otp_verifications WHERE id=?", (record["id"],)).fetchone()
            if updated and updated["fail_count"] >= 5:
                conn.execute("UPDATE otp_verifications SET is_used=1 WHERE id=?", (record["id"],))
                conn.commit()
                return False, "Too many failed attempts. Please request a new OTP."
            conn.commit()
            return False, "Invalid OTP. Please check and try again."

        cur_use = conn.execute(
            "UPDATE otp_verifications SET is_used=1 WHERE id=? AND is_used=0",
            (record["id"],),
        )
        conn.commit()
        if cur_use.rowcount != 1:
            return False, "OTP already used. Please request a new OTP."
        return True, "OTP verified."
    finally:
        conn.close()
