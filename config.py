import os
from dotenv import load_dotenv

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))

SECRET_KEY = os.environ.get("NEXCAMPUS_SECRET_KEY", "").strip()
if len(SECRET_KEY) < 32:
    raise RuntimeError("Set NEXCAMPUS_SECRET_KEY (32+ random characters) in .env")

GMAIL_OTP_REQUIRED = os.environ.get("GMAIL_OTP_REQUIRED", "true").strip().lower() not in ("false", "0", "no", "off")

EMAIL_MODE = os.environ.get("EMAIL_MODE", "live").strip().lower()
if EMAIL_MODE not in ("live", "terminal"):
    raise RuntimeError("EMAIL_MODE must be 'live' or 'terminal'")

COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "true").strip().lower() not in ("false", "0", "no", "off")

BREVO_API_KEY = os.environ.get("BREVO_API_KEY", "").strip()
BREVO_SENDER_EMAIL = os.environ.get("BREVO_SENDER_EMAIL", "").strip()

DATA_DIR = os.environ.get(
    "NEXCAMPUS_DATA_DIR",
    os.path.join(os.path.dirname(BASE_DIR), "nexcampus_data")
)
DATABASE_PATH = os.path.join(DATA_DIR, "database.db")
DB_PATH = DATABASE_PATH
UPLOAD_FOLDER = os.path.join(DATA_DIR, "uploads")
GENERATED_PDF_FOLDER = os.path.join(DATA_DIR, "generated_pdfs")
BACKUP_FOLDER = os.path.join(DATA_DIR, "backups")

for _d in (DATA_DIR, UPLOAD_FOLDER, GENERATED_PDF_FOLDER, BACKUP_FOLDER):
    os.makedirs(_d, mode=0o700, exist_ok=True)
