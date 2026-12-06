# NEXCAMPUS — Next-Gen College Registration & Verification Portal

> *"Smart student onboarding, built for today."*

**NEXCAMPUS** is a full-stack student registration, application, and document verification web portal built with **Python, Flask, and SQLite**. Developed as a student project by **1st Year B.Tech CSE (Section D)** students of **Dr. Sudhir Chandra Sur Institute of Technology and Sports Complex**.

**Live Demo:** [sumit2026.pythonanywhere.com](https://sumit2026.pythonanywhere.com)

---

## Key Features

- **Secure Authentication & Gmail OTP**
  - Gmail OTP verification for both student registration and login via Brevo HTTPS API
  - Server-side SVG CAPTCHA, CSRF protection on all `POST` requests, and 5-attempt login lockout
  - Single active session enforcement per student with automatic tab-close logout tracking

- **5-Step Block-Letter Application Wizard**
  - Guided step-by-step form with automatic uppercase formatting and SQLite persistence at each step
  - Covers Personal & Address Details, Academic Records, Aadhaar/PAN, Ration/Voter ID, and Bank/IFSC details
  - Fernet encryption at rest for sensitive IDs and bank account numbers

- **PDF Document Upload & Official Receipts**
  - Strict PDF-only (`<= 400 KB`) validation stored outside the application directory
  - Dynamic **Application Form Receipt PDF** and green-stamped **Approved Application PDF** generated with ReportLab

- **Admin Control Center**
  - Role-separated Primary (`SUPERADMIN`) and Backup Admin access
  - Live dashboard stats, search & status filters, per-document Verify/Reject workflow, and final approval controls
  - Login/logout IP monitoring and Primary-admin-only hot SQLite database backup downloads

- **24/7 Multilingual Automated Helpline**
  - Built-in floating assistant supporting **English**, **বাংলা (Bengali)**, and **हिन्दी (Hindi)**

---

## Tech Stack

- **Backend:** Python 3, Flask, SQLite (WAL mode)
- **Security:** `cryptography` (Fernet), Werkzeug password hashing, HMAC-SHA256 OTPs, `ProxyFix`
- **PDF & Email:** ReportLab, Brevo REST API
- **Frontend:** HTML5, CSS3 (Aurora Cyber-Mesh Dark UI), Vanilla JavaScript

---

## Presented By

1st Year B.Tech in CSE (Section D) Students  
**Dr. Sudhir Chandra Sur Institute of Technology and Sports Complex**
