"""SMTP email delivery service (Gmail App Password & standard TLS/SSL SMTP)."""

from email.message import EmailMessage
import html
import logging
import smtplib

from app.config import Settings

logger = logging.getLogger("nexus.email")


def _effective_smtp_user(settings: Settings) -> str:
    return (settings.smtp_username or settings.smtp_user or "").strip()


def is_smtp_configured(settings: Settings) -> bool:
    """Return True only when SMTP host, username (SMTP_USER/SMTP_USERNAME), and password are configured."""
    return bool(
        settings.smtp_host.strip()
        and _effective_smtp_user(settings)
        and settings.smtp_password.strip()
    )


def send_password_reset_email(
    recipient_email: str,
    code: str,
    display_name: str,
    settings: Settings,
    expires_minutes: int = 10,
) -> None:
    """Send a 6-digit password reset verification code to the user's email inbox."""
    username = _effective_smtp_user(settings)
    sender_email = (settings.smtp_from_email or username).strip()
    sender_name = settings.smtp_from_name.strip() or "Nexus Scam Shield Security"
    # Google App Passwords are often copied with spaces ("abcd efgh ijkl mnop")
    smtp_secret = settings.smtp_password.replace(" ", "").strip()

    msg = EmailMessage()
    msg["Subject"] = f"Nexus Scam Shield Password Reset Code: {code}"
    msg["From"] = f"{sender_name} <{sender_email}>"
    msg["To"] = recipient_email

    safe_name = (display_name or "User").strip()
    plain_body = (
        f"Hello {safe_name},\n\n"
        f"We received a request to reset your Nexus Scam Shield password.\n\n"
        f"Your 6-digit verification code is: {code}\n\n"
        f"This code expires in {expires_minutes} minutes and can only be used once.\n"
        f"If you did not request a password reset, you can safely ignore this email.\n\n"
        f"— Nexus Scam Shield Security"
    )
    msg.set_content(plain_body)

    escaped_name = html.escape(safe_name)
    html_body = f"""
    <div style="font-family:Arial,sans-serif;background:#050507;color:#e2e8f0;padding:24px;border-radius:12px;">
      <h2 style="color:#22d3ee;margin:0 0 12px;">Nexus Scam Shield Security</h2>
      <p style="margin:0 0 12px;">Hello <strong>{escaped_name}</strong>,</p>
      <p style="margin:0 0 16px;">Use this one-time verification code to reset your password:</p>
      <div style="font-size:28px;font-weight:800;letter-spacing:6px;color:#34d399;background:#000;border:1px solid #1e293b;padding:14px 20px;display:inline-block;border-radius:10px;">
        {code}
      </div>
      <p style="margin:16px 0 6px;font-size:13px;color:#94a3b8;">
        Expires in {expires_minutes} minutes. Never share this code with anyone.
      </p>
      <p style="margin:0;font-size:12px;color:#64748b;">
        If you did not request a password reset, ignore this email — your account stays protected.
      </p>
    </div>
    """
    msg.add_alternative(html_body, subtype="html")

    host = settings.smtp_host.strip()
    port = int(settings.smtp_port)

    if port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=12) as server:
            server.login(username, smtp_secret)
            server.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=12) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(username, smtp_secret)
            server.send_message(msg)

    logger.info("Password reset email dispatched via SMTP host=%s", host)
