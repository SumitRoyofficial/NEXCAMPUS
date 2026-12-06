import getpass
from datetime import datetime
from werkzeug.security import generate_password_hash
from database import init_db, get_db_connection


def main():
    init_db()
    conn = get_db_connection()

    existing = conn.execute("SELECT COUNT(*) AS cnt FROM admins").fetchone()["cnt"]
    if existing >= 2:
        print("Maximum limit of 2 Admin accounts reached. No new admin created.")
        conn.close()
        return

    print("=== NEXCAMPUS Secure Primary Admin Setup ===")
    admin_id = input("Enter Primary Admin ID (e.g., admin1): ").strip()
    full_name = input("Enter Admin Full Name: ").strip()

    while True:
        password = getpass.getpass("Enter Admin Password (hidden while typing): ")
        confirm = getpass.getpass("Confirm Admin Password: ")
        if len(password) < 6:
            print("Password must be at least 6 characters. Try again.")
        elif password != confirm:
            print("Passwords do not match. Try again.")
        else:
            break

    role = "primary" if existing == 0 else "backup"
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    password_hash = generate_password_hash(password)

    try:
        conn.execute(
            """
            INSERT INTO admins (admin_id, full_name, password_hash, role, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (admin_id, full_name, password_hash, role, now),
        )
        conn.commit()
        print(f"Success! {role.title()} Admin '{admin_id}' created in database.db.")
    except Exception as e:
        print(f"Could not create admin: {e}")
    finally:
        conn.close()


if __name__ == "__main__":
    main()