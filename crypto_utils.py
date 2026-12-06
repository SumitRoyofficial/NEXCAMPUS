import base64
import hashlib
from cryptography.fernet import Fernet, InvalidToken
import config

SENSITIVE_APP_COLS = (
    "student_aadhaar", "father_aadhaar", "mother_aadhaar",
    "student_pan", "father_pan", "mother_pan",
    "bank_account_no",
)


def _get_fernet():
    digest = hashlib.sha256(config.SECRET_KEY.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_val(value: str) -> str:
    if not value or value.startswith("gAAAA"):
        return value
    return _get_fernet().encrypt(value.encode("utf-8")).decode("utf-8")


def decrypt_val(value: str) -> str:
    if not value or not value.startswith("gAAAA"):
        return value
    try:
        return _get_fernet().decrypt(value.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        return value


def decrypt_app_row(app_row):
    if not app_row:
        return app_row
    data = dict(app_row)
    for col in SENSITIVE_APP_COLS:
        if col in data and data[col]:
            data[col] = decrypt_val(data[col])
    return data
