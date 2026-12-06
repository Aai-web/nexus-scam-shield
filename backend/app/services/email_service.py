"""SMTP email delivery service (Gmail App Password via SMTP_SSL:465 with STARTTLS:587 fallback)."""

from email.message import EmailMessage
import html
import logging
import os
import smtplib

from app.config import Settings

logger = logging.getLogger("nexus.email")


def _effective_smtp_host(settings: Settings | None = None) -> str:
    env_host = (os.getenv("SMTP_HOST") or "").strip()
    if settings is not None and (settings.smtp_host or "").strip():
        return settings.smtp_host.strip()
    return env_host or "smtp.gmail.com"


def _effective_smtp_user(settings: Settings | None = None) -> str:
    if settings is not None:
        cfg_user = (settings.smtp_username or settings.smtp_user or "").strip()
        if cfg_user:
            return cfg_user
    return (os.getenv("SMTP_USER") or os.getenv("SMTP_USERNAME") or "").strip()


def _effective_smtp_password(settings: Settings | None = None) -> str:
    cfg_pw = (settings.smtp_password or "").strip() if settings is not None else ""
    raw = cfg_pw or (os.getenv("SMTP_PASSWORD") or "").strip()
    # Google App Passwords are often copied with spaces ("abcd efgh ijkl mnop")
    return raw.replace(" ", "").strip()


def is_smtp_configured(settings: Settings) -> bool:
    """Return True when SMTP host and SMTP_USER/SMTP_USERNAME + SMTP_PASSWORD are configured."""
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
    """Send a 6-digit password reset code via Gmail SMTP_SSL (465) with STARTTLS (587) fallback."""
    username = _effective_smtp_user(settings)
    smtp_secret = _effective_smtp_password(settings)
    host = _effective_smtp_host(settings)
    sender_email = (settings.smtp_from_email or os.getenv("SMTP_FROM_EMAIL") or username).strip()
    sender_name = (settings.smtp_from_name or "Nexus Scam Shield Security").strip()
    clean_code = str(code).strip()

    msg = EmailMessage()
    msg["Subject"] = f"Nexus Scam Shield Password Reset Code: {clean_code}"
    msg["From"] = f"{sender_name} <{sender_email}>"
    msg["To"] = recipient_email

    safe_name = (display_name or "User").strip()
    plain_body = (
        f"Hello {safe_name},\n\n"
        f"We received a request to reset your Nexus Scam Shield password.\n\n"
        f"Your 6-digit verification code is: {clean_code}\n\n"
        f"This code expires in {expires_minutes} minutes and can only be used once.\n"
        f"If you did not request a password reset, you can safely ignore this email.\n\n"
        f"— Nexus Scam Shield Security"
    )
    msg.set_content(plain_body)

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
    msg.add_alternative(html_body, subtype="html")

    # Primary: Gmail SMTP_SSL on port 465 (fast fail after 15s); Fallback: STARTTLS on port 587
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
