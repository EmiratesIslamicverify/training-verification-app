#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Company document verification portal.

Runs with Python standard library only (http.server + sqlite3).
Company identity, support email, logos and external links are configurable from /admin.
"""

from __future__ import annotations

import argparse
import base64
import binascii
from contextlib import contextmanager
from datetime import date, datetime, time as dt_time, timedelta, timezone
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import hmac
import html
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import threading
import time
import traceback
from urllib.parse import parse_qs, quote, unquote, urlsplit
import xml.etree.ElementTree as ET

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DEFAULT_FOOTER_LOGO = BASE_DIR / "emirates-islamic-logo.png"
DB_PATH = Path(os.environ.get("TRAINING_DB_PATH", str(BASE_DIR / "data" / "training.db"))).resolve()

# Default company identity (editable from /admin settings; never a bank identity).
DEFAULT_COMPANY_NAME = "Aurora Document Services"
DEFAULT_SUPPORT_EMAIL = "support@aurora-documents.example"
BRAND_DIR = Path(os.environ.get("TRAINING_BRAND_DIR", str(DB_PATH.parent / "brand"))).resolve()
MAX_UPLOAD_BODY_BYTES = 32 * 1024 * 1024

DEFAULT_SETTINGS = {
    "company_name": DEFAULT_COMPANY_NAME,
    "support_email": DEFAULT_SUPPORT_EMAIL,
    "header_title": "Verify Document",
    "tab_title": "Document Verification Centre",
    "footer_note": "Aurora Document Services — Document Verification Portal",
    "default_ref": "DEMO-EXPIRED-02",
    "company_website": "",
    "privacy_url": "",
    "terms_url": "",
    "social_facebook": "",
    "social_twitter": "",
    "social_instagram": "",
    "social_youtube": "",
    "social_linkedin": "",
}
FORBIDDEN_COMPANY_RE = re.compile(
    r"(emirates\s*-?\s*islamic|emiratesislamic|emirates\s+nbd|emiratesnbd|\benbd\b|"
    r"central\s+bank|\bbank\b|\bbanking\b|customercareunit|abu\s+dhabi\s+commercial|"
    r"first\s+abu\s+dhabi|dubai\s+islamic|abu\s+dhabi\s+islamic|mashreq|hsbc|"
    r"standard\s+chartered|citibank|مصرف|بنك|رخصة|ترخيص|مرخص|مرخّص|licensed\s+by)",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$")
ET.register_namespace("", "http://www.w3.org/2000/svg")
LOGO_EXTENSIONS = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".webp": "image/webp",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".gif": "image/gif",
    ".bmp": "image/bmp",
}
FAVICON_EXTENSIONS = dict(LOGO_EXTENSIONS)
DEFAULT_FAVICON = STATIC_DIR / "logo-training.svg"

SESSION_COOKIE = "aurora_training_session"
SESSION_TTL_SECONDS = 8 * 60 * 60
PBKDF2_ITERATIONS = 240_000
DEFAULT_ADMIN_USER = os.environ.get("TRAINING_ADMIN_USER", "admin").strip() or "admin"
ENV_ADMIN_PASSWORD = os.environ.get("TRAINING_ADMIN_PASSWORD")
DEFAULT_ADMIN_PASSWORD = "Training@123"
INITIAL_ADMIN_PASSWORD = ENV_ADMIN_PASSWORD or DEFAULT_ADMIN_PASSWORD

ALLOWED_STATUS_MODES = {"auto", "valid", "expired", "revoked"}
ALLOWED_STATIC_FILES = {
    "styles.css": "text/css; charset=utf-8",
    "original-theme.css": "text/css; charset=utf-8",
    "site-extras.css": "text/css; charset=utf-8",
    "verify.js": "application/javascript; charset=utf-8",
    "admin.js": "application/javascript; charset=utf-8",
    "logo-training.svg": "image/svg+xml",
    "footer-logo-training.svg": "image/svg+xml",
    "icon-twitter-x.svg": "image/svg+xml",
    "icon-linkedin.svg": "image/svg+xml",
    "icon-valid.svg": "image/svg+xml",
    "icon-expired.svg": "image/svg+xml",
    "icon-revoked.svg": "image/svg+xml",
    "icon-notfound.svg": "image/svg+xml",
}
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
REFERENCE_RE = re.compile(r"^[A-Z0-9][A-Z0-9_-]{2,39}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{1,120}$")
OFFSET_RE = re.compile(r"^([+-])(\d{2}):(\d{2})$")

CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "form-action 'self'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)


# ---------------------------------------------------------------------------
# Database and password helpers
# ---------------------------------------------------------------------------

@contextmanager
def connect_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 15000")
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def hash_password(password: str, salt_hex: str | None = None, iterations: int = PBKDF2_ITERATIONS) -> tuple[str, str, int]:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return digest.hex(), salt.hex(), iterations


def verify_password(password: str, salt_hex: str, expected_hash: str, iterations: int) -> bool:
    actual_hash, _, _ = hash_password(password, salt_hex, iterations)
    return hmac.compare_digest(actual_hash, expected_hash)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def init_db() -> bool:
    """Initialize schema and seed data. Returns True if a new admin user was created."""
    created_admin = False
    with connect_db() as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS admin_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                iterations INTEGER NOT NULL,
                must_change_password INTEGER NOT NULL DEFAULT 1,
                created_at_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
                csrf_token TEXT NOT NULL,
                expires_at REAL NOT NULL,
                created_at REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

            CREATE TABLE IF NOT EXISTS app_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                reference_number TEXT NOT NULL UNIQUE COLLATE NOCASE,
                public_token TEXT NOT NULL UNIQUE,
                customer_name TEXT NOT NULL,
                document_type TEXT NOT NULL,
                issued_at_local TEXT NOT NULL,
                timezone_offset TEXT NOT NULL,
                valid_until_date TEXT NOT NULL,
                valid_until_time TEXT,
                status_mode TEXT NOT NULL DEFAULT 'auto',
                is_active INTEGER NOT NULL DEFAULT 1,
                admin_notes TEXT NOT NULL DEFAULT '',
                created_at_utc TEXT NOT NULL,
                updated_at_utc TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_records_active ON records(is_active);
            """
        )
        conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (time.time(),))

        user = conn.execute(
            "SELECT id FROM admin_users WHERE username = ? COLLATE NOCASE",
            (DEFAULT_ADMIN_USER,),
        ).fetchone()
        if not user:
            pw_hash, salt_hex, iterations = hash_password(INITIAL_ADMIN_PASSWORD)
            conn.execute(
                """INSERT INTO admin_users
                   (username, password_hash, salt, iterations, must_change_password, created_at_utc)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    DEFAULT_ADMIN_USER,
                    pw_hash,
                    salt_hex,
                    iterations,
                    0 if ENV_ADMIN_PASSWORD else 1,
                    utc_now_iso(),
                ),
            )
            created_admin = True

        seeded_row = conn.execute("SELECT value FROM app_meta WHERE key = 'seed_completed'").fetchone()
        if not seeded_row:
            count = conn.execute("SELECT COUNT(*) AS c FROM records").fetchone()["c"]
            if count == 0:
                seed_records(conn)
            conn.execute("INSERT OR REPLACE INTO app_meta (key, value) VALUES ('seed_completed', '1')")
    return created_admin


def seed_records(conn: sqlite3.Connection) -> None:
    offset = "+04:00"
    _, tz = parse_offset(offset)
    now_local = datetime.now(timezone.utc).astimezone(tz).replace(microsecond=0)
    samples = [
        {
            "reference_number": "DEMO-VALID-001",
            "customer_name": "Mohamed Ahmed Al Mansoori",
            "document_type": "No Liability Letter",
            "issued_at_local": (now_local - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:00"),
            "valid_until_date": (now_local + timedelta(days=30)).strftime("%Y-%m-%d"),
            "valid_until_time": None,
            "status_mode": "auto",
            "admin_notes": "سجل افتراضي ساري تُحسب حالته تلقائيًا حسب تاريخ الانتهاء.",
        },
        {
            "reference_number": "DEMO-EXPIRED-02",
            "customer_name": "Sara Abdullah Hassan",
            "document_type": "No Liability Letter",
            "issued_at_local": (now_local - timedelta(days=20)).strftime("%Y-%m-%dT%H:%M:00"),
            "valid_until_date": (now_local - timedelta(days=7)).strftime("%Y-%m-%d"),
            "valid_until_time": None,
            "status_mode": "auto",
            "admin_notes": "سجل افتراضي منتهي لأن تاريخ انتهاء الصلاحية مضى.",
        },
        {
            "reference_number": "DEMO-REVOKED-03",
            "customer_name": "Omar Khaled Nasser",
            "document_type": "No Liability Letter",
            "issued_at_local": (now_local - timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:00"),
            "valid_until_date": (now_local + timedelta(days=10)).strftime("%Y-%m-%d"),
            "valid_until_time": "12:00:00",
            "status_mode": "revoked",
            "admin_notes": "سجل افتراضي محدد كموقوف يدويًا حتى لو التاريخ لم ينتهِ.",
        },
    ]
    now_iso = utc_now_iso()
    for sample in samples:
        conn.execute(
            """INSERT INTO records
               (reference_number, public_token, customer_name, document_type,
                issued_at_local, timezone_offset, valid_until_date, valid_until_time,
                status_mode, is_active, admin_notes, created_at_utc, updated_at_utc)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)""",
            (
                sample["reference_number"],
                secrets.token_urlsafe(24),
                sample["customer_name"],
                sample["document_type"],
                sample["issued_at_local"],
                offset,
                sample["valid_until_date"],
                sample["valid_until_time"],
                sample["status_mode"],
                sample["admin_notes"],
                now_iso,
                now_iso,
            ),
        )


# ---------------------------------------------------------------------------
# Date/time and validation helpers
# ---------------------------------------------------------------------------

def parse_offset(value: str) -> tuple[str, timezone]:
    raw = str(value or "+04:00").strip()
    match = OFFSET_RE.match(raw)
    if not match:
        raise ValueError("صيغة فرق التوقيت غير صحيحة. استخدم مثال: +04:00")
    sign = 1 if match.group(1) == "+" else -1
    hours, minutes = int(match.group(2)), int(match.group(3))
    if minutes > 59 or hours > 14 or (hours == 14 and minutes > 0):
        raise ValueError("فرق التوقيت يجب أن يكون بين -14:00 و +14:00")
    total_minutes = sign * (hours * 60 + minutes)
    normalized_total = 0 if total_minutes == 0 else total_minutes
    norm_sign = "+" if normalized_total >= 0 else "-"
    abs_minutes = abs(normalized_total)
    normalized = f"{norm_sign}{abs_minutes // 60:02d}:{abs_minutes % 60:02d}"
    return normalized, timezone(timedelta(minutes=normalized_total))


def parse_local_datetime(value: str) -> datetime:
    raw = str(value or "").strip().replace(" ", "T")
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M"):
        try:
            result = datetime.strptime(raw, fmt)
            if not (2000 <= result.year <= 2100):
                raise ValueError
            return result.replace(microsecond=0)
        except ValueError:
            continue
    raise ValueError("تاريخ ووقت الإصدار غير صالحين (المسموح بين 2000 و 2100).")


def parse_date_value(value: str) -> date:
    try:
        result = datetime.strptime(str(value or "").strip(), "%Y-%m-%d").date()
        if not (2000 <= result.year <= 2100):
            raise ValueError
        return result
    except ValueError:
        raise ValueError("تاريخ انتهاء الصلاحية غير صالح (المسموح بين 2000 و 2100).") from None


def parse_time_value(value: str | None) -> dt_time | None:
    raw = str(value or "").strip()
    if not raw:
        return None
    for fmt in ("%H:%M:%S", "%H:%M"):
        try:
            return datetime.strptime(raw, fmt).time()
        except ValueError:
            continue
    raise ValueError("وقت انتهاء الصلاحية غير صالح. استخدم صيغة HH:MM.")


def clean_text(value, field_label: str, max_length: int, allow_empty: bool = False) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValueError(f"{field_label}: القيمة يجب أن تكون نصًا.")
    cleaned = " ".join(value.strip().split())
    if not allow_empty and not cleaned:
        raise ValueError(f"{field_label}: هذا الحقل مطلوب.")
    if len(cleaned) > max_length:
        raise ValueError(f"{field_label}: الحد الأقصى {max_length} حرفًا.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError(f"{field_label}: يحتوي على محارف غير مسموح بها.")
    return cleaned


def format_display(dt: datetime, include_time: bool) -> str:
    base = f"{dt.day:02d}-{MONTHS[dt.month - 1]}-{dt.year:04d}"
    if include_time:
        base += f" {dt.hour:02d}:{dt.minute:02d}"
    return base


def get_record_instants(row) -> tuple[datetime, datetime, bool]:
    _, tz = parse_offset(row["timezone_offset"])
    issued_local = parse_local_datetime(row["issued_at_local"])
    valid_date = parse_date_value(row["valid_until_date"])
    valid_time = parse_time_value(row["valid_until_time"])
    has_time = valid_time is not None
    valid_local = datetime.combine(valid_date, valid_time if has_time else dt_time(23, 59, 59))
    issued_utc = issued_local.replace(tzinfo=tz).astimezone(timezone.utc)
    expiry_utc = valid_local.replace(tzinfo=tz).astimezone(timezone.utc)
    return issued_utc, expiry_utc, has_time


def compute_status(row, now_utc: datetime | None = None) -> tuple[str, bool]:
    mode = row["status_mode"]
    if mode != "auto":
        return mode, True
    _, expiry_utc, _ = get_record_instants(row)
    current = now_utc or datetime.now(timezone.utc)
    return ("expired" if current > expiry_utc else "valid"), False


def clean_public_token(raw) -> str:
    """Normalize a user-chosen public link token (accepts raw token or pasted verify URL).

    Returns "" when empty so callers can keep existing token or auto-generate one.
    """
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise ValueError("رمز رابط الشهادة يجب أن يكون نصًا.")
    value = raw.strip()
    if not value:
        return ""

    if "?" in value or value.startswith("t=") or "&t=" in value:
        try:
            candidate = value
            if "?" in candidate:
                query_part = urlsplit(candidate).query if candidate.startswith(("http://", "https://")) else candidate.split("?", 1)[1].split("#", 1)[0]
            else:
                query_part = candidate.split("#", 1)[0]
            qs = parse_qs(query_part)
            if qs.get("t") and qs["t"][0]:
                value = qs["t"][0].strip()
        except Exception:
            pass

    if not TOKEN_RE.match(value):
        raise ValueError(
            "رمز رابط الشهادة يجب أن يكون حروفًا إنجليزية أو أرقامًا (يُسمح بـ - و _ فقط، دون مسافات أو رموز أخرى) وبحد أقصى 120 حرفًا، مثال: pME6rkDWaELlS20UNS3hbFtRuKd3ewPc"
        )
    return value


def validate_record_payload(data: dict, existing_reference: str | None = None) -> dict:
    if not isinstance(data, dict):
        raise ValueError("بيانات الطلب غير صالحة.")

    raw_ref = str(data.get("reference_number", "")).strip().upper()
    if not raw_ref:
        if existing_reference:
            raw_ref = existing_reference
        else:
            date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
            raw_ref = f"REF-{date_part}-{secrets.token_hex(3).upper()}"
    if not REFERENCE_RE.match(raw_ref):
        raise ValueError("الرقم المرجعي: 3 إلى 40 حرفًا من A-Z أو الأرقام، ويمكن استخدام - أو _.")

    customer_name = clean_text(data.get("customer_name"), "اسم العميل", 120)
    if len(customer_name) < 2:
        raise ValueError("اسم العميل يجب ألا يقل عن حرفين.")
    document_type = clean_text(data.get("document_type"), "نوع المستند", 120)

    issued_dt = parse_local_datetime(data.get("issued_at_local", ""))
    timezone_offset, _ = parse_offset(data.get("timezone_offset", "+04:00"))
    valid_until_date = parse_date_value(data.get("valid_until_date", "")).strftime("%Y-%m-%d")
    valid_until_time_obj = parse_time_value(data.get("valid_until_time"))
    valid_until_time = valid_until_time_obj.strftime("%H:%M:%S") if valid_until_time_obj else None

    status_mode = str(data.get("status_mode", "auto")).strip()
    if status_mode not in ALLOWED_STATUS_MODES:
        raise ValueError("وضع الحالة غير معروف.")

    is_active_value = data.get("is_active", True)
    if isinstance(is_active_value, bool):
        is_active = is_active_value
    elif is_active_value in (0, 1):
        is_active = bool(is_active_value)
    else:
        raise ValueError("قيمة تفعيل السجل غير صالحة.")

    admin_notes = data.get("admin_notes", "")
    if admin_notes is None:
        admin_notes = ""
    if not isinstance(admin_notes, str):
        raise ValueError("الملاحظات الداخلية يجب أن تكون نصًا.")
    admin_notes = admin_notes.strip()
    if len(admin_notes) > 500:
        raise ValueError("الملاحظات الداخلية لا يجب أن تتجاوز 500 حرف.")

    public_token = clean_public_token(data.get("public_token", ""))

    return {
        "reference_number": raw_ref,
        "public_token": public_token,
        "customer_name": customer_name,
        "document_type": document_type,
        "issued_at_local": issued_dt.strftime("%Y-%m-%dT%H:%M:%S"),
        "timezone_offset": timezone_offset,
        "valid_until_date": valid_until_date,
        "valid_until_time": valid_until_time,
        "status_mode": status_mode,
        "is_active": is_active,
        "admin_notes": admin_notes,
    }


def serialize_admin_record(row, now_utc: datetime | None = None, settings: dict | None = None) -> dict:
    cfg = settings or get_settings()
    current = now_utc or datetime.now(timezone.utc)
    status, is_override = compute_status(row, current)
    _, tz = parse_offset(row["timezone_offset"])
    issued_local = parse_local_datetime(row["issued_at_local"]).replace(tzinfo=tz)
    valid_date = parse_date_value(row["valid_until_date"])
    valid_time = parse_time_value(row["valid_until_time"])
    valid_local = datetime.combine(valid_date, valid_time) if valid_time else datetime.combine(valid_date, dt_time(23, 59, 59))
    valid_local = valid_local.replace(tzinfo=tz)
    return {
        "id": row["id"],
        "reference_number": row["reference_number"],
        "public_token": row["public_token"],
        "verify_path": f"/verify?t={row['public_token']}",
        "customer_name": row["customer_name"],
        "document_type": row["document_type"],
        "document_issuer": cfg["company_name"],
        "timezone_offset": row["timezone_offset"],
        "issued_at_local": row["issued_at_local"],
        "valid_until_date": row["valid_until_date"],
        "valid_until_time": row["valid_until_time"] or "",
        "status_mode": row["status_mode"],
        "is_active": bool(row["is_active"]),
        "admin_notes": row["admin_notes"],
        "created_at_utc": row["created_at_utc"],
        "updated_at_utc": row["updated_at_utc"],
        "computed_status": status,
        "is_override": is_override,
        "issued_at_display": format_display(issued_local, True),
        "valid_until_display": format_display(valid_local, valid_time is not None),
    }


def serialize_public_result(row, now_utc: datetime | None = None, settings: dict | None = None) -> dict:
    cfg = settings or get_settings()
    current = (now_utc or datetime.now(timezone.utc)).replace(microsecond=0)
    _, tz = parse_offset(row["timezone_offset"])
    issued_utc, expiry_utc, has_time = get_record_instants(row)
    issued_local = issued_utc.astimezone(tz)
    valid_local = expiry_utc.astimezone(tz)
    status, is_override = compute_status(row, current)
    current_local = current.astimezone(tz)
    return {
        "found": True,
        "record": {
            "document_issuer": cfg["company_name"],
            "support_email": cfg["support_email"],
            "customer_name": row["customer_name"],
            "document_type": row["document_type"],
            "reference_number": row["reference_number"],
            "status": status,
            "status_mode": row["status_mode"],
            "is_override": is_override,
            "issued_at_display": format_display(issued_local, True),
            "valid_until_display": format_display(valid_local, has_time),
            "valid_until_has_time": has_time,
            "timezone_offset": row["timezone_offset"],
            "verified_at_display": format_display(current_local, True) + f":{current_local.second:02d}",
        },
    }



# ---------------------------------------------------------------------------
# Company settings and brand logos
# ---------------------------------------------------------------------------

def get_settings(conn: sqlite3.Connection | None = None) -> dict:
    settings = dict(DEFAULT_SETTINGS)
    logo_version = "1"

    def _load(c: sqlite3.Connection) -> None:
        nonlocal logo_version
        rows = c.execute("SELECT key, value FROM app_meta WHERE key LIKE 'setting_%' OR key = 'logo_version'").fetchall()
        for row in rows:
            key = row["key"]
            if key == "logo_version":
                logo_version = str(row["value"])
            else:
                name = key[len("setting_"):]
                if name in DEFAULT_SETTINGS:
                    settings[name] = row["value"]

    if conn is not None:
        _load(conn)
    else:
        with connect_db() as c:
            _load(c)
    settings["logo_version"] = logo_version
    return settings


def save_settings(conn: sqlite3.Connection, settings: dict) -> None:
    for key in DEFAULT_SETTINGS:
        value = settings.get(key, DEFAULT_SETTINGS[key])
        conn.execute(
            "INSERT OR REPLACE INTO app_meta (key, value) VALUES (?, ?)",
            (f"setting_{key}", str(value)),
        )


def public_site_config(settings: dict | None = None) -> dict:
    src = settings or get_settings()
    out = {key: src.get(key, default) for key, default in DEFAULT_SETTINGS.items()}
    out["copyright_line"] = f"Copyright © {datetime.now().year}"
    out["logo_version"] = str(src.get("logo_version", "1"))
    return out


PUBLIC_STATUS_ICONS = {
    "valid": "/static/icon-valid.svg",
    "expired": "/static/icon-expired.svg",
    "revoked": "/static/icon-revoked.svg",
    "notfound": "/static/icon-notfound.svg",
}

PUBLIC_STATUS_TITLES = {
    "valid": "This document is valid",
    "expired": "This document is expired",
    "revoked": "This document is revoked",
}

_VERIFY_TEMPLATE_LOCK = threading.Lock()
_VERIFY_TEMPLATE_CACHE: dict = {"mtime": None, "text": ""}


def lookup_public_payload(query: dict, settings: dict | None = None) -> dict:
    """Shared public lookup used by /api/verify and initial HTML rendering."""
    cfg = settings or get_settings()
    site_cfg = public_site_config(cfg)

    token = (query.get("t", [""])[0] or "").strip()
    ref = (query.get("ref", [""])[0] or "").strip().upper()

    if token:
        if len(token) > 200 or not re.fullmatch(r"[A-Za-z0-9_-]+", token):
            return {"found": False, "reason": "invalid_link", "site": site_cfg}
        sql = "SELECT * FROM records WHERE public_token = ? AND is_active = 1"
        params = (token,)
    elif ref:
        sql = "SELECT * FROM records WHERE reference_number = ? COLLATE NOCASE AND is_active = 1"
        params = (ref,)
    else:
        default_ref = str(cfg.get("default_ref", "")).strip()
        if default_ref:
            sql = "SELECT * FROM records WHERE reference_number = ? COLLATE NOCASE AND is_active = 1"
            params = (default_ref,)
        else:
            return {"found": False, "reason": "empty", "site": site_cfg}

    with connect_db() as conn:
        row = conn.execute(sql, params).fetchone()

    if not row:
        return {"found": False, "reason": "not_found", "site": site_cfg}
    result = serialize_public_result(row, settings=cfg)
    result["site"] = site_cfg
    return result


def _read_verify_template() -> str:
    path = STATIC_DIR / "verify.html"
    mtime = path.stat().st_mtime_ns
    with _VERIFY_TEMPLATE_LOCK:
        if _VERIFY_TEMPLATE_CACHE["mtime"] != mtime:
            _VERIFY_TEMPLATE_CACHE["text"] = path.read_text(encoding="utf-8")
            _VERIFY_TEMPLATE_CACHE["mtime"] = mtime
        return _VERIFY_TEMPLATE_CACHE["text"]


def _set_tag_text(markup: str, element_id: str, text: str) -> str:
    pattern = re.compile(r'(<([a-zA-Z][a-zA-Z0-9]*)[^>]*(?<![\w-])id="' + re.escape(element_id) + r'"[^>]*>)([^<]*)(</\2>)')
    return pattern.sub(lambda m: m.group(1) + html.escape(str(text), quote=False) + m.group(4), markup, count=1)


def _set_page_title(markup: str, title_text: str) -> str:
    pattern = re.compile(r"(<title\b[^>]*>)(.*?)(</title>)", re.S)
    return pattern.sub(lambda m: m.group(1) + html.escape(str(title_text), quote=False) + m.group(3), markup, count=1)


def _set_tag_attr(markup: str, element_id: str, attr: str, value: str) -> str:
    tag_re = re.compile(r'<[a-zA-Z][^>]*(?<![\w-])id="' + re.escape(element_id) + r'"[^>]*>')

    def repl(m):
        tag = m.group(0)
        attr_re = re.compile(r'(?<![\w-])' + re.escape(attr) + r'="[^"]*"')
        replacement = f'{attr}="{html.escape(str(value), quote=True)}"'
        if attr_re.search(tag):
            return attr_re.sub(lambda _: replacement, tag, count=1)
        return tag[:-1] + " " + replacement + ">"

    return tag_re.sub(repl, markup, count=1)


def _safe_site_href(raw) -> str:
    return "" if raw is None else str(raw).strip()


def _set_link_config(markup: str, element_id: str, url, open_in_new_tab: bool) -> str:
    clean = _safe_site_href(url)
    markup = _set_tag_attr(markup, element_id, "href", clean or "#")
    tag_re = re.compile(r'<a\b[^>]*(?<![\w-])id="' + re.escape(element_id) + r'"[^>]*>')

    def repl(m):
        tag = re.sub(r'\s+target="[^"]*"', "", m.group(0))
        tag = re.sub(r'\s+rel="[^"]*"', "", tag)
        if clean and open_in_new_tab:
            tag = tag[:-1] + ' target="_blank" rel="noopener noreferrer">'
        return tag

    return tag_re.sub(repl, markup, count=1)


def render_verify_page_html(query: dict) -> bytes:
    """Render / and /verify with the final verification result already in the HTML.

    This prevents any flash of template/placeholder content before verify.js runs.
    """
    settings = get_settings()
    payload = lookup_public_payload(query, settings)
    site = payload["site"]
    markup = _read_verify_template()
    markup = _set_page_title(markup, site.get("tab_title") if site.get("tab_title") is not None else DEFAULT_SETTINGS["tab_title"])

    if payload.get("found") and payload.get("record"):
        rec = payload["record"]
        status = rec.get("status") if rec.get("status") in PUBLIC_STATUS_TITLES else "revoked"
        icon_src = PUBLIC_STATUS_ICONS[status]
        title = PUBLIC_STATUS_TITLES[status]
        issuer = rec.get("document_issuer") or ""
        desc = f"This is an authentic document issued by {issuer} on {rec.get('issued_at_display') or ''}"
        fields = {
            "field_issuer": issuer,
            "field_type": rec.get("document_type") or "—",
            "field_customer": rec.get("customer_name") or "—",
            "field_ref": rec.get("reference_number") or "—",
            "field_valid_till": rec.get("valid_until_display") or "—",
        }
    else:
        reason = payload.get("reason") or "not_found"
        title = "Document not found"
        desc = "We could not find a document matching the provided reference. Please check the reference number and try again."
        if reason == "invalid_link":
            title = "Invalid verification link"
            desc = "This verification link is not valid. Please use a valid link or search by reference number."
        elif reason == "empty":
            title = "Document Verification"
            desc = "Please enter a reference number to verify a document."
        icon_src = PUBLIC_STATUS_ICONS["notfound"]
        fields = {
            "field_issuer": site.get("company_name") or "—",
            "field_type": "—",
            "field_customer": "—",
            "field_ref": "—",
            "field_valid_till": "—",
        }

    markup = _set_tag_attr(markup, "status_icon", "src", icon_src)
    markup = _set_tag_text(markup, "status_title", title)
    markup = _set_tag_text(markup, "status_desc", desc)
    for field_id, value in fields.items():
        markup = _set_tag_text(markup, field_id, value)

    markup = _set_tag_text(markup, "header_title", site.get("header_title") if site.get("header_title") is not None else "Verify Document")
    markup = _set_tag_text(markup, "footer_note_line", site.get("footer_note") if site.get("footer_note") is not None else DEFAULT_SETTINGS["footer_note"])
    markup = _set_tag_text(markup, "copyright_line", site.get("copyright_line") or f"Copyright © {datetime.now().year}")

    support_email = (str(site.get("support_email")) if site.get("support_email") is not None else DEFAULT_SUPPORT_EMAIL).strip()
    markup = _set_tag_text(markup, "support_email_link", support_email)
    mail_href = "mailto:" + quote(support_email, safe="").replace("%40", "@")
    markup = _set_tag_attr(markup, "support_email_link", "href", mail_href)

    logo_suffix = "?v=" + quote(str(site.get("logo_version") or "1"), safe="")
    markup = _set_tag_attr(markup, "header_logo_img", "src", "/brand/logo-header" + logo_suffix)
    markup = _set_tag_attr(markup, "footer_logo_img", "src", "/brand/logo-footer" + logo_suffix)
    markup = _set_tag_attr(markup, "favicon_link", "href", "/brand/favicon" + logo_suffix)

    home_url = _safe_site_href(site.get("company_website")) or "/"
    markup = _set_link_config(markup, "brand_link", home_url, False)
    markup = _set_link_config(markup, "close_link", home_url, False)
    for link_id, key in (
        ("privacy_link", "privacy_url"),
        ("terms_link", "terms_url"),
        ("social_facebook", "social_facebook"),
        ("social_twitter", "social_twitter"),
        ("social_instagram", "social_instagram"),
        ("social_youtube", "social_youtube"),
        ("social_linkedin", "social_linkedin"),
    ):
        markup = _set_link_config(markup, link_id, site.get(key), False)

    return markup.encode("utf-8")


def admin_settings_payload(settings: dict | None = None) -> dict:
    src = settings or get_settings()
    out = public_site_config(src)
    out["has_custom_header_logo"] = find_custom_logo("header") is not None
    out["has_custom_footer_logo"] = find_custom_logo("footer") is not None
    return out


def contains_forbidden_company_text(text: str) -> bool:
    return bool(FORBIDDEN_COMPANY_RE.search(text))


def normalize_external_url(value, label: str = "") -> str:
    """Permissive link normalization — never rejects user input.

    Only bare domains (no scheme, not a relative path or #fragment) get https:// prefixed.
    """
    raw = "" if value is None else str(value).strip()
    if not raw:
        return ""
    if raw.startswith("/") or raw.startswith("#"):
        return raw
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", raw):
        return raw
    return "https://" + raw


def validate_settings_payload(data: dict, current: dict) -> dict:
    """Merge settings without content, format or length restrictions."""
    if not isinstance(data, dict):
        raise ValueError("بيانات الإعدادات غير صالحة.")
    merged = {key: current.get(key, default) for key, default in DEFAULT_SETTINGS.items()}

    for key in ("company_name", "support_email", "header_title", "tab_title", "footer_note"):
        if key in data:
            merged[key] = "" if data[key] is None else str(data[key])

    if "default_ref" in data:
        merged["default_ref"] = "" if data["default_ref"] is None else str(data["default_ref"]).strip()

    for key in (
        "company_website", "privacy_url", "terms_url",
        "social_facebook", "social_twitter", "social_instagram",
        "social_youtube", "social_linkedin",
    ):
        if key in data:
            merged[key] = normalize_external_url(data[key], key)

    return merged


SVG_ALLOWED_TAGS = {
    "svg", "g", "path", "rect", "circle", "ellipse", "line", "polyline", "polygon",
    "defs", "lineargradient", "radialgradient", "stop", "text", "tspan", "title",
    "desc", "clippath", "mask", "symbol", "use",
}


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def sanitize_svg_logo(raw: bytes) -> bytes:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("ملف SVG يجب أن يكون بترميز UTF-8.") from None
    if "<!" in text:
        raise ValueError("ملف SVG يحتوي على ترويسات غير مسموحة.")
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        raise ValueError("ملف SVG غير صالح أو تالف.") from None
    if _local_name(root.tag).lower() != "svg":
        raise ValueError("الملف ليس صورة SVG صالحة.")

    def clean_element(elem) -> None:
        tag_local = _local_name(elem.tag).lower()
        if tag_local not in SVG_ALLOWED_TAGS:
            raise ValueError(f"عنصر SVG غير مسموح به: {tag_local}")
        for attr_name in list(elem.attrib.keys()):
            local = _local_name(attr_name).lower()
            val = str(elem.attrib[attr_name]).strip()
            val_low = val.lower()
            compact = re.sub(r"\s+", "", val_low)
            bad = (
                local.startswith("on")
                or local in ("src", "srcset", "style")
                or "javascript:" in val_low
                or "data:text" in val_low
                or "http://" in val_low
                or "https://" in val_low
                or (local == "href" and not val.startswith("#"))
            )
            if "url(" in compact:
                refs = re.findall(r"url\(([^)]*)\)", compact)
                if any(not r.startswith("#") for r in refs):
                    bad = True
            if bad:
                raise ValueError("ملف SVG يحتوي على خاصية أو رابط غير آمن.")
        for child in list(elem):
            clean_element(child)

    clean_element(root)
    return ET.tostring(root, encoding="utf-8", xml_declaration=False)


def _logo_ext_map(kind: str) -> dict:
    return FAVICON_EXTENSIONS if kind == "favicon" else LOGO_EXTENSIONS


def find_custom_logo(kind: str) -> tuple[Path, str] | None:
    for ext, mime in _logo_ext_map(kind).items():
        candidate = BRAND_DIR / f"{kind}{ext}"
        if candidate.is_file():
            return candidate, mime
    return None


def remove_custom_logo(kind: str) -> None:
    BRAND_DIR.mkdir(parents=True, exist_ok=True)
    for ext in _logo_ext_map(kind):
        candidate = BRAND_DIR / f"{kind}{ext}"
        if candidate.exists():
            candidate.unlink()


def bump_logo_version() -> None:
    with connect_db() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO app_meta (key, value) VALUES ('logo_version', ?)",
            (str(time.time_ns()),),
        )


def save_custom_logo(kind: str, data_b64: str) -> None:
    if kind not in ("header", "footer", "favicon"):
        raise ValueError("نوع الشعار غير صالح.")
    if not isinstance(data_b64, str):
        raise ValueError("تعذّر قراءة ملف الصورة.")
    try:
        raw = base64.b64decode(data_b64, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("تعذّر قراءة ملف الصورة.") from None
    if not raw:
        raise ValueError("ملف الصورة فارغ.")

    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        ext, content = ".png", raw
    elif raw.startswith(b"\xff\xd8\xff"):
        ext, content = ".jpg", raw
    elif raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        ext, content = ".webp", raw
    elif raw.startswith(b"\x00\x00\x01\x00"):
        ext, content = ".ico", raw
    elif raw[:6] in (b"GIF87a", b"GIF89a"):
        ext, content = ".gif", raw
    elif raw[:2] == b"BM":
        ext, content = ".bmp", raw
    elif raw.lstrip()[:1] == b"<":
        try:
            root = ET.fromstring(raw.decode("utf-8", errors="strict"))
            is_svg = _local_name(root.tag).lower() == "svg"
        except Exception:
            is_svg = False
        if not is_svg:
            raise ValueError("ملف SVG غير صالح. تأكد أن الملف بصيغة SVG صحيحة.")
        # Rendered exclusively via <img> / icon link; scripts are also blocked via response CSP.
        ext, content = ".svg", raw
    else:
        raise ValueError("صيغة الملف غير مدعومة. استخدم صورة PNG أو JPG أو WebP أو SVG أو ICO أو GIF أو BMP.")

    BRAND_DIR.mkdir(parents=True, exist_ok=True)
    remove_custom_logo(kind)
    (BRAND_DIR / f"{kind}{ext}").write_bytes(content)
    bump_logo_version()


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------

class SlidingWindowLimiter:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.events: dict[str, list[float]] = {}

    def allow(self, key: str, limit: int, window_seconds: float) -> tuple[bool, int]:
        now = time.time()
        with self.lock:
            timestamps = [ts for ts in self.events.get(key, []) if now - ts < window_seconds]
            if len(timestamps) >= limit:
                retry = max(1, int(window_seconds - (now - min(timestamps))) + 1)
                self.events[key] = timestamps
                return False, retry
            timestamps.append(now)
            self.events[key] = timestamps
            return True, 0

    def clear(self, key: str) -> None:
        with self.lock:
            self.events.pop(key, None)


VERIFY_LIMITER = SlidingWindowLimiter()
LOGIN_LIMITER = SlidingWindowLimiter()


# ---------------------------------------------------------------------------
# HTTP server and routes
# ---------------------------------------------------------------------------

class TrainingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class Handler(BaseHTTPRequestHandler):
    server_version = "CompanyDocVerify/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        # Never write ?t= tokens into console logs.
        safe_path = urlsplit(self.path).path
        sys.stderr.write(f"[{self.log_date_time_string()}] {self.client_address[0]} {self.command} {safe_path}\n")

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", CSP)
        super().end_headers()

    def send_bytes(self, status: int, body: bytes, content_type: str, cache_control: str = "no-store", extra_headers: list[tuple[str, str]] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache_control)
        if extra_headers:
            for name, value in extra_headers:
                self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_json(self, status: int, payload: dict, extra_headers: list[tuple[str, str]] | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_bytes(status, body, "application/json; charset=utf-8", "no-store", extra_headers)

    def send_file(self, path: Path, content_type: str) -> None:
        try:
            body = path.read_bytes()
        except OSError:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "الملف غير موجود."})
            return
        self.send_bytes(HTTPStatus.OK, body, content_type)

    def read_json(self) -> dict:
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            raise ValueError("Content-Type يجب أن يكون application/json.")
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("حجم الطلب غير صالح.") from None
        if length <= 0 or length > MAX_UPLOAD_BODY_BYTES:
            raise ValueError("حجم الطلب فارغ أو يتجاوز الحد المسموح.")
        raw = self.rfile.read(length)
        self._body_bytes_read = int(getattr(self, "_body_bytes_read", 0)) + len(raw)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("تعذّر قراءة بيانات JSON.") from None
        if not isinstance(data, dict):
            raise ValueError("بيانات الطلب يجب أن تكون كائن JSON.")
        return data

    def origin_is_same_host(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        try:
            parsed = urlsplit(origin)
        except ValueError:
            return False
        host = (self.headers.get("Host") or "").lower()
        return parsed.scheme in ("http", "https") and parsed.netloc.lower() == host

    def get_session(self) -> dict | None:
        cookie_header = self.headers.get("Cookie", "")
        if not cookie_header:
            return None
        try:
            cookie = SimpleCookie()
            cookie.load(cookie_header)
            morsel = cookie.get(SESSION_COOKIE)
            if not morsel:
                return None
            raw_token = morsel.value
        except CookieError:
            return None
        if not raw_token or len(raw_token) > 200:
            return None
        token_hash = sha256_hex(raw_token)
        now = time.time()
        with connect_db() as conn:
            row = conn.execute(
                """SELECT s.token_hash, s.csrf_token, s.expires_at,
                          u.id AS user_id, u.username, u.must_change_password
                   FROM sessions s
                   JOIN admin_users u ON u.id = s.user_id
                   WHERE s.token_hash = ? AND s.expires_at > ?""",
                (token_hash, now),
            ).fetchone()
            if row:
                conn.execute(
                    "UPDATE sessions SET expires_at = ? WHERE token_hash = ?",
                    (now + SESSION_TTL_SECONDS, token_hash),
                )
            return dict(row) if row else None

    def require_admin(self, csrf_required: bool = False) -> dict | None:
        session = self.get_session()
        if not session:
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "انتهت الجلسة أو لم يتم تسجيل الدخول.", "code": "AUTH_REQUIRED"})
            return None
        if csrf_required:
            supplied_csrf = self.headers.get("X-CSRF-Token", "")
            if not supplied_csrf or not hmac.compare_digest(supplied_csrf, session["csrf_token"]):
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "رمز الحماية CSRF غير صالح. أعد تحميل الصفحة.", "code": "CSRF_FAILED"})
                return None
        if not self.origin_is_same_host():
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "طلب مرفوض بسبب مصدر غير متطابق.", "code": "BAD_ORIGIN"})
            return None
        return session

    def do_HEAD(self) -> None:
        self.route_request()

    def do_GET(self) -> None:
        self.route_request()

    def do_POST(self) -> None:
        self.route_request()

    def do_PUT(self) -> None:
        self.route_request()

    def do_DELETE(self) -> None:
        self.route_request()

    def route_request(self) -> None:
        self._body_bytes_read = 0
        try:
            self._route_request_inner()
        finally:
            self._drain_unread_body()

    def _drain_unread_body(self) -> None:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            length = 0
        if length <= 0:
            return
        if length > MAX_UPLOAD_BODY_BYTES:
            self.close_connection = True
            return
        remaining = max(0, length - int(getattr(self, "_body_bytes_read", 0)))
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 65_536))
            if not chunk:
                break
            remaining -= len(chunk)

    def _route_request_inner(self) -> None:
        try:
            parsed = urlsplit(self.path)
            path = unquote(parsed.path)
            query = parse_qs(parsed.query, keep_blank_values=True)
            method = self.command

            if method in ("GET", "HEAD"):
                if path in ("/", "/verify", "/verify/"):
                    has_lookup = bool(
                        (query.get("t", [""])[0] or "").strip()
                        or (query.get("ref", [""])[0] or "").strip()
                    )
                    if path == "/" and not has_lookup:
                        self.send_bytes(
                            HTTPStatus.FOUND,
                            b"",
                            "text/plain; charset=utf-8",
                            "no-store",
                            [("Location", "https://emiratesislamic.ae")],
                        )
                        return
                    self.send_bytes(HTTPStatus.OK, render_verify_page_html(query), "text/html; charset=utf-8", "no-store")
                    return
                if path in ("/admin", "/admin/"):
                    self.send_file(STATIC_DIR / "admin.html", "text/html; charset=utf-8")
                    return
                if path == "/favicon.ico" or path == "/brand/favicon":
                    self.handle_brand_logo("favicon")
                    return
                if path == "/brand/logo-header":
                    self.handle_brand_logo("header")
                    return
                if path == "/brand/logo-footer":
                    self.handle_brand_logo("footer")
                    return
                if path == "/api/public-config":
                    self.send_json(HTTPStatus.OK, {"ok": True, "site": public_site_config(get_settings())})
                    return
                if path.startswith("/static/"):
                    filename = path[len("/static/"):]
                    if filename in ALLOWED_STATIC_FILES and "/" not in filename and "\\" not in filename:
                        self.send_file(STATIC_DIR / filename, ALLOWED_STATIC_FILES[filename])
                    else:
                        self.send_json(HTTPStatus.NOT_FOUND, {"error": "غير موجود."})
                    return

            if method == "GET" and path == "/api/health":
                self.send_json(HTTPStatus.OK, {"ok": True, "issuer": get_settings()["company_name"], "server_time_utc": utc_now_iso()})
                return
            if method == "GET" and path == "/api/verify":
                self.handle_public_verify(query)
                return

            if path == "/api/admin/login" and method == "POST":
                self.handle_login()
                return
            if path == "/api/admin/logout" and method == "POST":
                self.handle_logout()
                return
            if path == "/api/admin/session" and method == "GET":
                session = self.get_session()
                if not session:
                    self.send_json(HTTPStatus.OK, {"authenticated": False})
                else:
                    self.send_json(HTTPStatus.OK, {
                        "authenticated": True,
                        "username": session["username"],
                        "csrf_token": session["csrf_token"],
                        "must_change_password": bool(session["must_change_password"]),
                        "settings": public_site_config(get_settings()),
                    })
                return
            if path == "/api/admin/password" and method == "POST":
                self.handle_change_password()
                return
            if path == "/api/admin/settings" and method == "GET":
                self.handle_get_settings()
                return
            if path == "/api/admin/settings" and method == "PUT":
                self.handle_update_settings()
                return
            if path == "/api/admin/settings/logo" and method == "POST":
                self.handle_upload_logo()
                return
            if path == "/api/admin/settings/logo/reset" and method == "POST":
                self.handle_reset_logo()
                return

            if path == "/api/admin/records" and method == "GET":
                self.handle_list_records(query)
                return
            if path == "/api/admin/records" and method == "POST":
                self.handle_create_record()
                return

            match_token_rotate = re.fullmatch(r"/api/admin/records/(\d+)/rotate-token", path)
            if match_token_rotate and method == "POST":
                self.handle_rotate_token(int(match_token_rotate.group(1)))
                return

            match_record = re.fullmatch(r"/api/admin/records/(\d+)", path)
            if match_record:
                record_id = int(match_record.group(1))
                if method == "GET":
                    self.handle_get_record(record_id)
                    return
                if method == "PUT":
                    self.handle_update_record(record_id)
                    return
                if method == "DELETE":
                    self.handle_delete_record(record_id)
                    return

            if method not in ("GET", "HEAD"):
                self.send_json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "طريقة الطلب غير مسموحة."}, [("Allow", "GET, HEAD")])
            else:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "المسار غير موجود."})
        except BrokenPipeError:
            pass
        except Exception:
            traceback.print_exc()
            try:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "حدث خطأ داخلي في الخادم."})
            except Exception:
                pass

    # -- Public handlers ----------------------------------------------------

    def handle_public_verify(self, query: dict) -> None:
        allowed, retry = VERIFY_LIMITER.allow(self.client_address[0], 120, 60)
        if not allowed:
            self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "طلبات كثيرة جدًا. حاول بعد قليل.", "retry_after": retry})
            return
        self.send_json(HTTPStatus.OK, lookup_public_payload(query, get_settings()))

    # -- Admin auth handlers ------------------------------------------------

    def handle_login(self) -> None:
        ip = self.client_address[0]
        allowed, retry = LOGIN_LIMITER.allow(ip, 8, 5 * 60)
        if not allowed:
            self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": f"محاولات دخول كثيرة. حاول بعد {retry} ثانية."})
            return
        if self.headers.get("X-Training-App") != "1" or not self.origin_is_same_host():
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "طلب دخول غير صالح المصدر."})
            return

        try:
            data = self.read_json()
        except ValueError as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
        if len(username) > 100 or len(password) > 300:
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "اسم المستخدم أو كلمة المرور غير صحيحة."})
            return

        with connect_db() as conn:
            user = conn.execute("SELECT * FROM admin_users WHERE username = ? COLLATE NOCASE", (username,)).fetchone()

        if not user or not verify_password(password, user["salt"], user["password_hash"], user["iterations"]):
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "اسم المستخدم أو كلمة المرور غير صحيحة."})
            return

        LOGIN_LIMITER.clear(ip)
        raw_session = secrets.token_urlsafe(32)
        token_hash = sha256_hex(raw_session)
        csrf_token = secrets.token_urlsafe(24)
        now = time.time()
        with connect_db() as conn:
            conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
                (token_hash, user["id"], csrf_token, now + SESSION_TTL_SECONDS, now),
            )

        cookie = f"{SESSION_COOKIE}={raw_session}; HttpOnly; Path=/; SameSite=Strict; Max-Age={SESSION_TTL_SECONDS}"
        self.send_json(HTTPStatus.OK, {
            "ok": True,
            "authenticated": True,
            "username": user["username"],
            "csrf_token": csrf_token,
            "must_change_password": bool(user["must_change_password"]),
            "settings": public_site_config(get_settings()),
        }, [("Set-Cookie", cookie)])

    def handle_logout(self) -> None:
        session = self.require_admin(csrf_required=True)
        if not session:
            return
        with connect_db() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (session["token_hash"],))
        expired_cookie = f"{SESSION_COOKIE}=; HttpOnly; Path=/; SameSite=Strict; Max-Age=0"
        self.send_json(HTTPStatus.OK, {"ok": True}, [("Set-Cookie", expired_cookie)])

    def handle_change_password(self) -> None:
        session = self.require_admin(csrf_required=True)
        if not session:
            return
        try:
            data = self.read_json()
        except ValueError as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        current_password = str(data.get("current_password", ""))
        new_password = str(data.get("new_password", ""))
        if len(new_password) < 10 or len(new_password) > 200:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "كلمة المرور الجديدة يجب أن تكون بين 10 و 200 حرف."})
            return
        if not re.search(r"[A-Za-z]", new_password) or not re.search(r"\d", new_password):
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "كلمة المرور الجديدة يجب أن تحتوي على حروف وأرقام."})
            return

        with connect_db() as conn:
            user = conn.execute("SELECT * FROM admin_users WHERE id = ?", (session["user_id"],)).fetchone()
            if not user or not verify_password(current_password, user["salt"], user["password_hash"], user["iterations"]):
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "كلمة المرور الحالية غير صحيحة."})
                return
            pw_hash, salt_hex, iterations = hash_password(new_password)
            conn.execute(
                "UPDATE admin_users SET password_hash = ?, salt = ?, iterations = ?, must_change_password = 0 WHERE id = ?",
                (pw_hash, salt_hex, iterations, user["id"]),
            )
            conn.execute("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?", (user["id"], session["token_hash"]))

        self.send_json(HTTPStatus.OK, {"ok": True})

    # -- Admin record handlers ----------------------------------------------

    def handle_list_records(self, query: dict) -> None:
        session = self.require_admin()
        if not session:
            return

        q = (query.get("q", [""])[0] or "").strip().lower()[:120]
        status_filter = (query.get("status", ["all"])[0] or "all").strip().lower()
        try:
            page = max(1, int(query.get("page", ["1"])[0]))
            page_size = min(100, max(5, int(query.get("page_size", ["20"])[0])))
        except ValueError:
            page, page_size = 1, 20

        now_utc = datetime.now(timezone.utc)
        with connect_db() as conn:
            rows = conn.execute("SELECT * FROM records ORDER BY created_at_utc DESC, id DESC").fetchall()

        settings = get_settings()
        all_items = [serialize_admin_record(row, now_utc, settings) for row in rows]
        active_items = [item for item in all_items if item["is_active"]]
        stats = {
            "total": len(all_items),
            "active": len(active_items),
            "valid": sum(1 for item in active_items if item["computed_status"] == "valid"),
            "expired": sum(1 for item in active_items if item["computed_status"] == "expired"),
            "revoked": sum(1 for item in active_items if item["computed_status"] == "revoked"),
            "override": sum(1 for item in active_items if item["is_override"]),
            "inactive": len(all_items) - len(active_items),
        }

        def matches_filter(item: dict) -> bool:
            if q:
                haystack = f"{item['reference_number']} {item['customer_name']} {item['document_type']}".lower()
                if q not in haystack:
                    return False
            if status_filter == "all":
                return True
            if status_filter == "inactive":
                return not item["is_active"]
            if not item["is_active"]:
                return False
            if status_filter == "manual":
                return item["is_override"]
            if status_filter in ("valid", "expired", "revoked"):
                return item["computed_status"] == status_filter
            return True

        filtered = [item for item in all_items if matches_filter(item)]
        total = len(filtered)
        total_pages = max(1, (total + page_size - 1) // page_size)
        page = min(page, total_pages)
        start = (page - 1) * page_size
        items = filtered[start:start + page_size]

        self.send_json(HTTPStatus.OK, {
            "items": items,
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
            "stats": stats,
            "server_time_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        })

    def handle_get_record(self, record_id: int) -> None:
        session = self.require_admin()
        if not session:
            return
        with connect_db() as conn:
            row = conn.execute("SELECT * FROM records WHERE id = ?", (record_id,)).fetchone()
        if not row:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "السجل غير موجود."})
            return
        self.send_json(HTTPStatus.OK, {"item": serialize_admin_record(row)})

    def handle_create_record(self) -> None:
        session = self.require_admin(csrf_required=True)
        if not session:
            return
        try:
            data = self.read_json()
            cleaned = validate_record_payload(data)
        except ValueError as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        now_iso = utc_now_iso()
        public_token = cleaned["public_token"] or secrets.token_urlsafe(24)
        try:
            with connect_db() as conn:
                if conn.execute("SELECT 1 FROM records WHERE public_token = ?", (public_token,)).fetchone():
                    self.send_json(HTTPStatus.CONFLICT, {"error": "رمز الرابط (Token) مستخدم بالفعل لشهادة أخرى. اختر رمزًا آخر أو اضغط توليد رمز عشوائي."})
                    return
                cursor = conn.execute(
                    """INSERT INTO records
                       (reference_number, public_token, customer_name, document_type,
                        issued_at_local, timezone_offset, valid_until_date, valid_until_time,
                        status_mode, is_active, admin_notes, created_at_utc, updated_at_utc)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        cleaned["reference_number"],
                        public_token,
                        cleaned["customer_name"],
                        cleaned["document_type"],
                        cleaned["issued_at_local"],
                        cleaned["timezone_offset"],
                        cleaned["valid_until_date"],
                        cleaned["valid_until_time"],
                        cleaned["status_mode"],
                        1 if cleaned["is_active"] else 0,
                        cleaned["admin_notes"],
                        now_iso,
                        now_iso,
                    ),
                )
                record_id = cursor.lastrowid
                row = conn.execute("SELECT * FROM records WHERE id = ?", (record_id,)).fetchone()
        except sqlite3.IntegrityError:
            self.send_json(HTTPStatus.CONFLICT, {"error": "الرقم المرجعي أو رمز الرابط مستخدم بالفعل. اختر قيمة أخرى."})
            return

        self.send_json(HTTPStatus.CREATED, {"ok": True, "item": serialize_admin_record(row)})

    def handle_update_record(self, record_id: int) -> None:
        session = self.require_admin(csrf_required=True)
        if not session:
            return
        with connect_db() as conn:
            existing = conn.execute("SELECT * FROM records WHERE id = ?", (record_id,)).fetchone()
        if not existing:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "السجل غير موجود."})
            return

        try:
            data = self.read_json()
            cleaned = validate_record_payload(data, existing_reference=existing["reference_number"])
        except ValueError as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        public_token = cleaned["public_token"] or existing["public_token"]
        try:
            with connect_db() as conn:
                if conn.execute("SELECT 1 FROM records WHERE public_token = ? AND id != ?", (public_token, record_id)).fetchone():
                    self.send_json(HTTPStatus.CONFLICT, {"error": "رمز الرابط (Token) مستخدم بالفعل لشهادة أخرى. اختر رمزًا آخر أو اضغط توليد رمز عشوائي."})
                    return
                conn.execute(
                    """UPDATE records SET
                       reference_number = ?, public_token = ?, customer_name = ?, document_type = ?,
                       issued_at_local = ?, timezone_offset = ?, valid_until_date = ?,
                       valid_until_time = ?, status_mode = ?, is_active = ?,
                       admin_notes = ?, updated_at_utc = ?
                       WHERE id = ?""",
                    (
                        cleaned["reference_number"],
                        public_token,
                        cleaned["customer_name"],
                        cleaned["document_type"],
                        cleaned["issued_at_local"],
                        cleaned["timezone_offset"],
                        cleaned["valid_until_date"],
                        cleaned["valid_until_time"],
                        cleaned["status_mode"],
                        1 if cleaned["is_active"] else 0,
                        cleaned["admin_notes"],
                        utc_now_iso(),
                        record_id,
                    ),
                )
                row = conn.execute("SELECT * FROM records WHERE id = ?", (record_id,)).fetchone()
        except sqlite3.IntegrityError:
            self.send_json(HTTPStatus.CONFLICT, {"error": "الرقم المرجعي أو رمز الرابط مستخدم بالفعل. اختر قيمة أخرى."})
            return

        self.send_json(HTTPStatus.OK, {"ok": True, "item": serialize_admin_record(row)})

    def handle_delete_record(self, record_id: int) -> None:
        session = self.require_admin(csrf_required=True)
        if not session:
            return
        with connect_db() as conn:
            cursor = conn.execute("DELETE FROM records WHERE id = ?", (record_id,))
        if cursor.rowcount == 0:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "السجل غير موجود."})
            return
        self.send_json(HTTPStatus.OK, {"ok": True})

    def handle_rotate_token(self, record_id: int) -> None:
        session = self.require_admin(csrf_required=True)
        if not session:
            return
        new_token = secrets.token_urlsafe(24)
        with connect_db() as conn:
            cursor = conn.execute(
                "UPDATE records SET public_token = ?, updated_at_utc = ? WHERE id = ?",
                (new_token, utc_now_iso(), record_id),
            )
            if cursor.rowcount == 0:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "السجل غير موجود."})
                return
            row = conn.execute("SELECT * FROM records WHERE id = ?", (record_id,)).fetchone()
        self.send_json(HTTPStatus.OK, {"ok": True, "item": serialize_admin_record(row)})

    # -- Company settings & logo handlers -------------------------------------

    def handle_brand_logo(self, kind: str) -> None:
        custom = find_custom_logo(kind)
        extra = [("Content-Security-Policy", "script-src 'none'; object-src 'none'")]
        if custom:
            path, mime = custom
            try:
                body = path.read_bytes()
            except OSError:
                body = b""
            if body:
                self.send_bytes(HTTPStatus.OK, body, mime, cache_control="no-cache", extra_headers=extra)
                return
        if kind in ("header", "favicon"):
            self.send_file_bytes(STATIC_DIR / "logo-training.svg", "image/svg+xml", "no-cache", extra)
        else:
            self.send_file_bytes(DEFAULT_FOOTER_LOGO, "image/png", "no-cache", extra)

    def send_file_bytes(self, path: Path, content_type: str, cache_control: str, extra_headers: list) -> None:
        try:
            body = path.read_bytes()
        except OSError:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "الملف غير موجود."})
            return
        self.send_bytes(HTTPStatus.OK, body, content_type, cache_control, extra_headers)

    def handle_get_settings(self) -> None:
        session = self.require_admin(csrf_required=False)
        if not session:
            return
        self.send_json(HTTPStatus.OK, {"ok": True, "settings": admin_settings_payload()})

    def handle_update_settings(self) -> None:
        session = self.require_admin(csrf_required=True)
        if not session:
            return
        try:
            data = self.read_json()
            with connect_db() as conn:
                current = get_settings(conn)
                merged = validate_settings_payload(data, current)
                save_settings(conn, merged)
        except ValueError as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        self.send_json(HTTPStatus.OK, {"ok": True, "settings": admin_settings_payload()})

    def handle_upload_logo(self) -> None:
        session = self.require_admin(csrf_required=True)
        if not session:
            return
        try:
            data = self.read_json()
            kind = str(data.get("kind", ""))
            if kind not in ("header", "footer", "favicon"):
                raise ValueError("نوع الشعار غير صالح.")
            save_custom_logo(kind, data.get("data_base64", ""))
        except ValueError as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        self.send_json(HTTPStatus.OK, {"ok": True, "settings": admin_settings_payload()})

    def handle_reset_logo(self) -> None:
        session = self.require_admin(csrf_required=True)
        if not session:
            return
        try:
            data = self.read_json()
            kind = str(data.get("kind", ""))
            if kind not in ("header", "footer", "favicon"):
                raise ValueError("نوع الشعار غير صالح.")
            remove_custom_logo(kind)
            bump_logo_version()
        except ValueError as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        self.send_json(HTTPStatus.OK, {"ok": True, "settings": admin_settings_payload()})


def main() -> None:
    parser = argparse.ArgumentParser(description="Company Document Verification Portal")
    hosted_env = bool(os.environ.get("PORT") or os.environ.get("RAILWAY_ENVIRONMENT"))
    default_host = os.environ.get("TRAINING_HOST") or ("0.0.0.0" if hosted_env else "127.0.0.1")
    default_port = int(os.environ.get("TRAINING_PORT") or os.environ.get("PORT") or "8000")
    parser.add_argument("--host", default=default_host)
    parser.add_argument("--port", type=int, default=int(default_port))
    parser.add_argument("--open", action="store_true", help="Open the admin page in the default browser after startup")
    args = parser.parse_args()

    created_admin = init_db()
    server = TrainingHTTPServer((args.host, args.port), Handler)
    actual_host, actual_port = server.server_address[0], server.server_address[1]
    display_host = "127.0.0.1" if args.host in ("0.0.0.0", "::") else args.host
    base_url = f"http://{display_host}:{actual_port}"

    print("=" * 74)
    print("  Company Document Verification Portal — منصة التحقق من المستندات")
    print("  Public verification :", f"{base_url}/")
    print("  Admin dashboard     :", f"{base_url}/admin")
    print("  Admin username      :", DEFAULT_ADMIN_USER)
    if created_admin:
        if ENV_ADMIN_PASSWORD:
            print("  Initial password    : (the TRAINING_ADMIN_PASSWORD environment value)")
        else:
            print("  Initial password    :", DEFAULT_ADMIN_PASSWORD, "(غيّرها من لوحة التحكم)")
    else:
        print("  Admin password      : (existing password saved in database)")
    print("  Database            :", str(DB_PATH))
    if args.host not in ("127.0.0.1", "localhost"):
        print("  WARNING: Listening on a non-loopback interface. Use HTTPS and restrict admin access in production.")
    print("=" * 74)
    sys.stdout.flush()

    if args.open:
        import webbrowser
        timer = threading.Timer(1.0, lambda: webbrowser.open_new_tab(f"{base_url}/admin"))
        timer.daemon = True
        timer.start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping server...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
