"""Transactional email delivery: Brevo HTTPS API (port 443) primary, Gmail SMTP secondary fallback."""

from email.message import EmailMessage
import html
import logging
import os
import smtplib

import httpx

from app.config import Settings

logger = logging.getLogger("nexus.email")
BREVO_SMTP_EMAIL_URL = "https://api.brevo.com/v3/smtp/email"


def _effective_brevo_api_key(settings: Settings | None = None) -> str:
    env_key = (os.getenv("BREVO_API_KEY") or "").strip()
    if env_key:
        return env_key
    if settings is not None:
        return (getattr(settings, "brevo_api_key", "") or "").strip()
    return ""


def _effective_smtp_host(settings: Settings | None = None) -> str:
    env_host = (os.getenv("SMTP_HOST") or "").strip()
    if settings is not None and (settings.smtp_host or "").strip():
        return settings.smtp_host.strip()
    return env_host or "smtp.gmail.com"


def _effective_smtp_user(settings: Settings | None = None) -> str:
    env_user = (os.getenv("SMTP_USER") or os.getenv("SMTP_USERNAME") or "").strip()
    if env_user:
        return env_user
    if settings is not None:
        return (settings.smtp_username or settings.smtp_user or "").strip()
    return ""


def _effective_smtp_password(settings: Settings | None = None) -> str:
    env_pw = (os.getenv("SMTP_PASSWORD") or "").strip()
    cfg_pw = (settings.smtp_password or "").strip() if settings is not None else ""
    raw = env_pw or cfg_pw
    # Google App Passwords are often copied with spaces ("abcd efgh ijkl mnop")
    return raw.replace(" ", "").strip()


def _effective_sender_email(settings: Settings | None = None) -> str:
    env_from = (os.getenv("SMTP_FROM_EMAIL") or "").strip()
    cfg_from = (settings.smtp_from_email or "").strip() if settings is not None else ""
    return (env_from or cfg_from or _effective_smtp_user(settings)).strip()


def is_smtp_configured(settings: Settings) -> bool:
    """Return True when Brevo HTTPS API key + sender email OR raw SMTP credentials are configured."""
    if _effective_brevo_api_key(settings) and _effective_sender_email(settings):
        return True
    return bool(
        _effective_smtp_host(settings)
        and _effective_smtp_user(settings)
        and _effective_smtp_password(settings)
    )


def send_password_reset_email(
    recipient_email: str,
    code: str,
    display_name: str,
    settings: Settings,
    expires_minutes: int = 10,
) -> None:
    """Send a 6-digit password reset code via Brevo HTTPS API (primary) or Gmail SMTP fallback."""
    sender_email = _effective_sender_email(settings)
    clean_code = str(code).strip()
    safe_name = (display_name or "User").strip()

    plain_body = (
        f"Hello {safe_name},\n\n"
        f"We received a request to reset your Nexus Scam Shield password.\n\n"
        f"Your 6-digit verification code is: {clean_code}\n\n"
        f"This code expires in {expires_minutes} minutes and can only be used once.\n"
        f"If you did not request a password reset, you can safely ignore this email.\n\n"
        f"— Nexus Scam Shield Security"
    )

    escaped_name = html.escape(safe_name)
    html_body = f"""
    <div style="font-family:Arial,sans-serif;background:#0F0C0A;color:#FAF7F2;padding:24px;border-radius:14px;border:1px solid #EAB30833;">
      <h2 style="color:#FACC15;margin:0 0 12px;">Nexus Scam Shield Security</h2>
      <p style="margin:0 0 12px;color:#D6CFC7;">Hello <strong style="color:#FAF7F2;">{escaped_name}</strong>,</p>
      <p style="margin:0 0 16px;color:#D6CFC7;">Use this one-time 6-digit verification code to reset your password:</p>
      <div style="font-size:28px;font-weight:800;letter-spacing:6px;color:#FACC15;background:#1A1512;border:1px solid #EAB30866;padding:14px 20px;display:inline-block;border-radius:10px;font-family:monospace;">
        {html.escape(clean_code)}
      </div>
      <p style="margin:16px 0 6px;font-size:13px;color:#FDE68A;">
        This code expires in <strong>{expires_minutes} minutes</strong>. Never share this code with anyone.
      </p>
      <p style="margin:0;font-size:12px;color:#94A3B8;">
        If you did not request a password reset, you can safely ignore this email.
      </p>
    </div>
    """

    # Primary: Brevo HTTPS Transactional Email API (port 443 — bypasses Render SMTP blocks)
    brevo_api_key = _effective_brevo_api_key(settings)
    if brevo_api_key:
        if not sender_email:
            raise RuntimeError("BREVO_API_KEY is set but SMTP_USER / SMTP_FROM_EMAIL sender address is missing.")
        headers = {
            "api-key": brevo_api_key,
            "content-type": "application/json",
            "accept": "application/json",
        }
        payload = {
            "sender": {"name": "Nexus Scam Shield", "email": sender_email},
            "to": [{"email": recipient_email}],
            "subject": "Nexus Scam Shield - Password Reset Code",
            "htmlContent": html_body,
            "textContent": plain_body,
        }
        try:
            with httpx.Client(timeout=15.0) as client:
                resp = client.post(BREVO_SMTP_EMAIL_URL, headers=headers, json=payload)
            if 200 <= resp.status_code < 300:
                logger.info(
                    "Brevo HTTPS email sent to %s from %s (status=%s, response=%s)",
                    recipient_email,
                    sender_email,
                    resp.status_code,
                    resp.text[:300],
                )
                return
            logger.error(
                "Brevo HTTPS API rejected reset email for %s (status=%s, body=%s)",
                recipient_email,
                resp.status_code,
                resp.text[:500],
            )
            raise RuntimeError(f"Brevo API delivery failed ({resp.status_code}): {resp.text[:300]}")
        except Exception as brevo_exc:
            logger.error("Brevo HTTPS API error sending reset email to %s: %s", recipient_email, brevo_exc)
            raise

    # Secondary fallback only when BREVO_API_KEY is not set: Gmail SMTP_SSL:465 -> STARTTLS:587
    username = _effective_smtp_user(settings)
    smtp_secret = _effective_smtp_password(settings)
    host = _effective_smtp_host(settings)
    sender_name = (settings.smtp_from_name or "Nexus Scam Shield").strip()

    msg = EmailMessage()
    msg["Subject"] = "Nexus Scam Shield - Password Reset Code"
    msg["From"] = f"{sender_name} <{sender_email}>"
    msg["To"] = recipient_email
    msg.set_content(plain_body)
    msg.add_alternative(html_body, subtype="html")

    try:
        with smtplib.SMTP_SSL(host, 465, timeout=15) as server:
            server.login(username, smtp_secret)
            server.send_message(msg)
        logger.info("Password reset email delivered to %s via SMTP_SSL (%s:465)", recipient_email, host)
        return
    except Exception as ssl_exc:
        logger.warning(
            "SMTP_SSL %s:465 delivery failed for %s (%s); falling back to STARTTLS port 587.",
            host,
            recipient_email,
            ssl_exc,
        )

    try:
        with smtplib.SMTP(host, 587, timeout=15) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(username, smtp_secret)
            server.send_message(msg)
        logger.info("Password reset email delivered to %s via STARTTLS (%s:587)", recipient_email, host)
    except Exception as tls_exc:
        logger.error(
            "Password reset email delivery failed on both %s:465 and %s:587 for %s: %s",
            host,
            host,
            recipient_email,
            tls_exc,
        )
        raise tls_exc
