import sqlite3
from config import DATABASE_PATH


def get_db_connection():
    conn = sqlite3.connect(DATABASE_PATH, timeout=20)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 20000;")
    return conn


def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("PRAGMA journal_mode = WAL;")
    except sqlite3.OperationalError:
        pass

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT, admin_id TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'backup',
            is_active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, last_login TEXT, last_logout TEXT
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL, password_hash TEXT NOT NULL, phone TEXT NOT NULL, gmail TEXT UNIQUE NOT NULL,
            phone_verified INTEGER NOT NULL DEFAULT 0, gmail_verified INTEGER NOT NULL DEFAULT 0,
            approval_status TEXT NOT NULL DEFAULT 'Pending Approval',
            application_status TEXT NOT NULL DEFAULT 'Not Submitted',
            created_at TEXT NOT NULL, last_login TEXT, last_logout TEXT, last_ip TEXT,
            is_active_session INTEGER NOT NULL DEFAULT 0
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS registrations (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL, phone TEXT NOT NULL, gmail TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Pending Approval', reviewed_by TEXT, reviewed_at TEXT,
            rejection_reason TEXT, created_at TEXT NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS otp_verifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL, otp_type TEXT NOT NULL,
            otp_hash TEXT NOT NULL, expires_at TEXT NOT NULL, is_used INTEGER NOT NULL DEFAULT 0,
            fail_count INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS otp_rate_limits (
            id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL DEFAULT '', ip_address TEXT NOT NULL, created_at TEXT NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT NOT NULL, role TEXT NOT NULL,
            session_token TEXT UNIQUE NOT NULL, ip_address TEXT, is_active INTEGER NOT NULL DEFAULT 1,
            login_at TEXT NOT NULL, logout_at TEXT, closing_at TEXT, last_seen TEXT
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT NOT NULL, role TEXT NOT NULL,
            action_type TEXT NOT NULL, ip_address TEXT, event_date TEXT NOT NULL,
            event_time TEXT NOT NULL, created_at TEXT NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_attempts (
            account_id TEXT PRIMARY KEY, fail_count INTEGER NOT NULL DEFAULT 0, locked_until TEXT
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS captchas (
            captcha_id TEXT PRIMARY KEY, answer TEXT NOT NULL, expires_at TEXT NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS applications (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT UNIQUE NOT NULL,
            reference_number TEXT UNIQUE NOT NULL, full_name TEXT NOT NULL,
            father_name TEXT NOT NULL, mother_name TEXT NOT NULL,
            hs_reg_no TEXT NOT NULL, hs_roll_no TEXT NOT NULL,
            dob TEXT, caste_category TEXT, student_id TEXT, college_name TEXT,
            address TEXT, state TEXT, district TEXT, pin_code TEXT,
            comm_address TEXT, comm_state TEXT, comm_district TEXT, comm_pin_code TEXT,
            student_aadhaar TEXT, father_aadhaar TEXT, mother_aadhaar TEXT,
            student_pan TEXT, father_pan TEXT, mother_pan TEXT,
            student_religion TEXT, father_religion TEXT, mother_religion TEXT,
            student_voter_id TEXT, father_voter_id TEXT, mother_voter_id TEXT,
            student_ration_card TEXT, father_ration_card TEXT, mother_ration_card TEXT,
            bank_name TEXT, branch_name TEXT, bank_account_no TEXT, ifsc_code TEXT,
            status TEXT NOT NULL DEFAULT 'Draft', rejection_reason TEXT,
            submitted_at TEXT, approved_at TEXT, approved_by TEXT
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS uploaded_documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, doc_type TEXT NOT NULL,
            stored_filename TEXT NOT NULL, original_filename TEXT NOT NULL,
            file_size INTEGER NOT NULL, uploaded_at TEXT NOT NULL, UNIQUE(user_id, doc_type)
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS document_verifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, doc_type TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Submitted', rejection_reason TEXT,
            verified_by TEXT, verified_at TEXT, UNIQUE(user_id, doc_type)
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS application_approvals (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, reference_number TEXT NOT NULL,
            approved_by TEXT NOT NULL, approved_at TEXT NOT NULL, remarks TEXT
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS generated_pdfs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL,
            pdf_type TEXT NOT NULL, file_path TEXT NOT NULL, generated_at TEXT NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, channel TEXT NOT NULL,
            recipient TEXT NOT NULL, subject TEXT, message TEXT NOT NULL,
            status TEXT NOT NULL, created_at TEXT NOT NULL
        )
    """)

    existing_cols = {row["name"] for row in cursor.execute("PRAGMA table_info(applications)").fetchall()}
    for col in [
        "dob", "caste_category", "student_id", "college_name",
        "address", "state", "district", "pin_code",
        "comm_address", "comm_state", "comm_district", "comm_pin_code",
        "student_aadhaar", "father_aadhaar", "mother_aadhaar",
        "student_pan", "father_pan", "mother_pan",
        "student_religion", "father_religion", "mother_religion",
        "student_voter_id", "father_voter_id", "mother_voter_id",
        "student_ration_card", "father_ration_card", "mother_ration_card",
        "bank_name", "branch_name", "bank_account_no", "ifsc_code",
    ]:
        if col not in existing_cols:
            cursor.execute(f"ALTER TABLE applications ADD COLUMN {col} TEXT")

    otp_cols = {row["name"] for row in cursor.execute("PRAGMA table_info(otp_verifications)").fetchall()}
    if "fail_count" not in otp_cols:
        cursor.execute("ALTER TABLE otp_verifications ADD COLUMN fail_count INTEGER NOT NULL DEFAULT 0")

    rate_cols = {row["name"] for row in cursor.execute("PRAGMA table_info(otp_rate_limits)").fetchall()}
    if "target" not in rate_cols:
        cursor.execute("ALTER TABLE otp_rate_limits ADD COLUMN target TEXT NOT NULL DEFAULT ''")

    sess_cols = {row["name"] for row in cursor.execute("PRAGMA table_info(login_sessions)").fetchall()}
    for sc in ["closing_at", "last_seen"]:
        if sc not in sess_cols:
            cursor.execute(f"ALTER TABLE login_sessions ADD COLUMN {sc} TEXT")
    cursor.execute("UPDATE login_sessions SET last_seen = login_at WHERE last_seen IS NULL")

    for sql in [
        "CREATE INDEX IF NOT EXISTS idx_login_sessions_acct ON login_sessions(account_id, role, is_active)",
        "CREATE INDEX IF NOT EXISTS idx_otp_target ON otp_verifications(target, otp_type, is_used)",
        "CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id)",
        "CREATE INDEX IF NOT EXISTS idx_generated_pdfs_user ON generated_pdfs(user_id)",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_one_active_user_session ON login_sessions(account_id) WHERE is_active = 1 AND role = 'user'",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_uploaded_docs_unique ON uploaded_documents(user_id, doc_type)",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_reg_user_unique ON registrations(user_id)",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_app_student_id ON applications(student_id) WHERE student_id IS NOT NULL AND student_id != ''",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_app_student_aadhaar ON applications(student_aadhaar) WHERE student_aadhaar IS NOT NULL AND student_aadhaar != ''",
    ]:
        try:
            cursor.execute(sql)
        except sqlite3.IntegrityError:
            pass

    conn.commit()
    conn.close()
