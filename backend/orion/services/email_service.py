"""
Orion Security Platform — Email & Google SMTP Service.

PURPOSE: Handles sending email verification codes (OTP), security alerts,
and system notifications via Google's SMTP (smtp.gmail.com) with robust fallback logging.
"""
from __future__ import annotations

import asyncio
import html
import logging
import os
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Optional

logger = logging.getLogger("orion.email")


def _get_smtp_config():
    raw_pwd = os.getenv("SMTP_PASSWORD", "") or os.getenv("GMAIL_APP_PASSWORD", "")
    pwd = raw_pwd.replace('"', '').replace("'", "").replace(" ", "").strip()
    user = os.getenv("SMTP_USER", "badsectors4u@gmail.com").strip()
    return {
        "host": os.getenv("SMTP_HOST", "smtp.gmail.com").strip(),
        "port": int(os.getenv("SMTP_PORT", "587")),
        "user": user,
        "password": pwd,
        "from_addr": os.getenv("SMTP_FROM", f"Orion Security <{user}>").strip(),
    }


def _send_sync(to_email: str, subject: str, html_content: str, text_content: str = "") -> bool:
    cfg = _get_smtp_config()
    
    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = cfg["from_addr"]
    msg["To"] = to_email
    
    if text_content:
        msg.attach(MIMEText(text_content, "plain", "utf-8"))
    msg.attach(MIMEText(html_content, "html", "utf-8"))

    # If no password is provided in env, log fallback code clearly
    if not cfg["password"]:
        logger.warning(
            f"[EMAIL SERVICE WARNING] SMTP_PASSWORD / GMAIL_APP_PASSWORD is not set. "
            f"Email to {to_email} was NOT dispatched via network. "
            f"Subject: '{subject}'."
        )
        return False

    try:
        if cfg["port"] == 465:
            server = smtplib.SMTP_SSL(cfg["host"], cfg["port"], timeout=15)
        else:
            server = smtplib.SMTP(cfg["host"], cfg["port"], timeout=15)
            server.ehlo()
            server.starttls()
            server.ehlo()

        server.login(cfg["user"], cfg["password"])
        server.sendmail(cfg["user"], [to_email], msg.as_string())
        server.quit()
        logger.info(f"Email successfully delivered to {to_email} via Google SMTP.")
        return True
    except Exception as exc:
        logger.error(f"Failed to send email to {to_email} via SMTP: {exc}")
        return False


def send_verification_email_sync(to_email: str, code: str, username: str = "") -> bool:
    """Synchronous OTP sender suitable for FastAPI BackgroundTasks."""
    import html as _html

    logger.info("Dispatching verification email OTP for %s", to_email)

    subject = f"Orion Security — Your Verification Code: {code}"
    display_name = _html.escape(username or to_email.split("@")[0])

    html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Verification Code</title>
</head>
<body style="margin: 0; padding: 0; background-color: #060a12; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; color: #ffffff;">
  <table width="100%" border="0" cellspacing="0" cellpadding="0" style="background-color: #0A0E1A; padding: 40px 15px;">
    <tr>
      <td align="center">
        <table width="100%" max-width="520" border="0" cellspacing="0" cellpadding="0" style="max-width: 520px; background-color: #111729; border: 1px solid #1B2440; border-radius: 12px; overflow: hidden;">
          <tr>
            <td height="4" style="background-color: #2F6FED;"></td>
          </tr>
          <tr>
            <td style="padding: 32px 32px 20px 32px; text-align: center;">
              <h1 style="margin: 0; font-size: 22px; font-weight: 600; color: #E8EBF4; letter-spacing: 0.5px;">
                ORION <span style="color: #5FA8FF;">SECURITY</span>
              </h1>
              <p style="margin: 6px 0 0 0; font-size: 13px; color: #AEB6C9;">
                Autonomous Security Assessment Platform
              </p>
            </td>
          </tr>
          <tr>
            <td style="padding: 0 32px 28px 32px;">
              <div style="border-top: 1px solid #1B2440; padding-top: 24px;">
                <p style="margin: 0 0 16px 0; font-size: 15px; color: #E8EBF4; line-height: 1.5;">
                  Hello <strong>{display_name}</strong>,
                </p>
                <p style="margin: 0 0 24px 0; font-size: 14px; color: #AEB6C9; line-height: 1.6;">
                  Use the 6-digit verification code below to complete your sign-in to the Orion Security Platform.
                </p>
                <div style="text-align: center; margin: 28px 0;">
                  <div style="display: inline-block; background-color: #0A0E1A; border: 1px solid #2F6FED; border-radius: 10px; padding: 14px 32px; font-size: 32px; font-weight: 700; letter-spacing: 8px; color: #5FA8FF;">
                    {code}
                  </div>
                </div>
                <p style="margin: 0; font-size: 12px; color: #747E95; text-align: center;">
                  This code expires in <strong>5 minutes</strong>. If you did not request this, please secure your account.
                </p>
              </div>
            </td>
          </tr>
          <tr>
            <td style="background-color: #0A0E1A; padding: 20px 32px; border-top: 1px solid #1B2440; text-align: center;">
              <p style="margin: 0; font-size: 12px; color: #747E95;">
                Sent automatically by Orion Security Platform via Google SMTP.
              </p>
              <p style="margin: 4px 0 0 0; font-size: 11px; color: #747E95;">
                Confidential Security Intelligence System
              </p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>
"""
    text = f"Your Orion Security verification code is: {code}\nThis code is valid for 5 minutes."
    return _send_sync(to_email, subject, html, text)


async def send_verification_email(to_email: str, code: str, username: str = "") -> bool:
    """Async wrapper for send_verification_email_sync."""
    return await asyncio.to_thread(send_verification_email_sync, to_email, code, username)


def _format_duration_label(duration_seconds: Optional[float]) -> str:
    if duration_seconds is None or duration_seconds < 0:
        return "N/A"
    total = int(round(duration_seconds))
    mins, secs = divmod(total, 60)
    if mins >= 60:
        hrs, mins = divmod(mins, 60)
        return f"{hrs}h {mins}m {secs}s"
    if mins > 0:
        return f"{mins}m {secs}s"
    return f"{secs}s"


def send_scan_complete_email_sync(
    to_email: str,
    username: str,
    target: str,
    scan_kind: str,
    status: str,
    finding_counts: Optional[dict],
    score: Optional[int],
    duration_seconds: Optional[float],
    scan_id: str,
    error: str = "",
) -> bool:
    """Sends scan completion (success or failure) report notification email."""
    if not to_email or "@" not in to_email:
        return False

    counts = finding_counts or {}
    crit = int(counts.get("critical", 0) or 0)
    high = int(counts.get("high", 0) or 0)
    med = int(counts.get("medium", 0) or 0)
    low = int(counts.get("low", 0) or 0)
    info = int(counts.get("info", 0) or 0)
    total_findings = crit + high + med + low + info

    is_ok = status == "success"
    status_label = "Completed" if is_ok else ("Failed" if status == "failed" else status.capitalize())
    status_color = "#3DD68C" if is_ok else "#E5484D"
    app_url = os.getenv("ORION_APP_URL", "https://orion1.me/app").rstrip("/")
    report_url = f"{app_url}/#/findings/{html.escape(scan_id)}"

    safe_user = html.escape(username or to_email.split("@")[0])
    safe_target = html.escape(target)
    safe_kind = html.escape((scan_kind or "web").upper())
    safe_error = html.escape(error[:300]) if error else ""
    dur_label = _format_duration_label(duration_seconds)
    score_label = f"{score}/100" if score is not None else "N/A"

    subject = (
        f"Orion Security — Scan {status_label}: {target} "
        f"({total_findings} finding{'s' if total_findings != 1 else ''})"
    )

    err_block = (
        f'<div style="margin-top:16px;padding:12px 14px;background-color:#26121A;border:1px solid #E5484D;'
        f'border-radius:8px;font-size:13px;color:#F5B5B8;"><strong>Note:</strong> {safe_error}</div>'
        if safe_error and not is_ok
        else ""
    )

    html_body = f"""
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Orion Scan {status_label}</title>
</head>
<body style="margin:0;padding:0;background-color:#0A0E1A;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#E8EBF4;">
  <table width="100%" border="0" cellspacing="0" cellpadding="0" style="background-color:#0A0E1A;padding:36px 15px;">
    <tr>
      <td align="center">
        <table width="100%" border="0" cellspacing="0" cellpadding="0" style="max-width:560px;background-color:#111729;border:1px solid #1B2440;border-radius:12px;overflow:hidden;">
          <tr><td height="4" style="background-color:#2F6FED;"></td></tr>
          <tr>
            <td style="padding:28px 32px 18px 32px;">
              <div style="font-size:12px;font-weight:600;letter-spacing:1.2px;color:#5FA8FF;text-transform:uppercase;">ORION SECURITY PLATFORM</div>
              <h1 style="margin:8px 0 4px 0;font-size:20px;font-weight:600;color:#E8EBF4;">Security Assessment {status_label}</h1>
              <p style="margin:0;font-size:13px;color:#AEB6C9;">Hello <strong>{safe_user}</strong>, your automated security scan has finished.</p>
            </td>
          </tr>
          <tr>
            <td style="padding:0 32px 24px 32px;">
              <table width="100%" border="0" cellspacing="0" cellpadding="0" style="background-color:#0B101E;border:1px solid #1B2440;border-radius:10px;padding:16px;">
                <tr>
                  <td style="padding:6px 12px;font-size:12px;color:#7B88A2;">TARGET</td>
                  <td style="padding:6px 12px;font-size:13px;color:#E8EBF4;font-family:monospace;" align="right">{safe_target}</td>
                </tr>
                <tr>
                  <td style="padding:6px 12px;font-size:12px;color:#7B88A2;">PIPELINE TYPE</td>
                  <td style="padding:6px 12px;font-size:13px;color:#E8EBF4;" align="right">{safe_kind}</td>
                </tr>
                <tr>
                  <td style="padding:6px 12px;font-size:12px;color:#7B88A2;">STATUS</td>
                  <td style="padding:6px 12px;font-size:13px;font-weight:600;color:{status_color};" align="right">{status_label}</td>
                </tr>
                <tr>
                  <td style="padding:6px 12px;font-size:12px;color:#7B88A2;">DURATION</td>
                  <td style="padding:6px 12px;font-size:13px;color:#E8EBF4;" align="right">{dur_label}</td>
                </tr>
                <tr>
                  <td style="padding:6px 12px;font-size:12px;color:#7B88A2;">SECURITY SCORE</td>
                  <td style="padding:6px 12px;font-size:13px;font-weight:700;color:#5FA8FF;" align="right">{score_label}</td>
                </tr>
              </table>

              <table width="100%" border="0" cellspacing="8" cellpadding="0" style="margin-top:14px;">
                <tr>
                  <td align="center" style="background-color:#0B101E;border:1px solid #1B2440;border-radius:8px;padding:10px 6px;">
                    <div style="font-size:18px;font-weight:700;color:#E5484D;">{crit}</div>
                    <div style="font-size:11px;color:#7B88A2;">CRITICAL</div>
                  </td>
                  <td align="center" style="background-color:#0B101E;border:1px solid #1B2440;border-radius:8px;padding:10px 6px;">
                    <div style="font-size:18px;font-weight:700;color:#F97316;">{high}</div>
                    <div style="font-size:11px;color:#7B88A2;">HIGH</div>
                  </td>
                  <td align="center" style="background-color:#0B101E;border:1px solid #1B2440;border-radius:8px;padding:10px 6px;">
                    <div style="font-size:18px;font-weight:700;color:#EAB308;">{med}</div>
                    <div style="font-size:11px;color:#7B88A2;">MEDIUM</div>
                  </td>
                  <td align="center" style="background-color:#0B101E;border:1px solid #1B2440;border-radius:8px;padding:10px 6px;">
                    <div style="font-size:18px;font-weight:700;color:#5FA8FF;">{low}</div>
                    <div style="font-size:11px;color:#7B88A2;">LOW</div>
                  </td>
                </tr>
              </table>
              {err_block}
              <div style="text-align:center;margin-top:24px;">
                <a href="{report_url}" style="display:inline-block;background-color:#2F6FED;color:#FFFFFF;text-decoration:none;font-size:14px;font-weight:600;padding:12px 26px;border-radius:8px;">Open Full Report in Scan Reports</a>
              </div>
            </td>
          </tr>
          <tr>
            <td style="background-color:#0A0E1A;padding:16px 32px;border-top:1px solid #1B2440;text-align:center;">
              <p style="margin:0;font-size:12px;color:#7B88A2;">Automated notification from Orion Security Platform.</p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>
"""
    text_body = (
        f"Orion Security Assessment {status_label}\n"
        f"Target: {target}\n"
        f"Type: {scan_kind}\n"
        f"Duration: {dur_label}\n"
        f"Security Score: {score_label}\n"
        f"Findings: Critical={crit}, High={high}, Medium={med}, Low={low}, Info={info}\n"
        f"View Report: {report_url}\n"
    )
    return _send_sync(to_email, subject, html_body, text_body)


async def send_scan_complete_email(
    to_email: str,
    username: str,
    target: str,
    scan_kind: str,
    status: str,
    finding_counts: Optional[dict],
    score: Optional[int],
    duration_seconds: Optional[float],
    scan_id: str,
    error: str = "",
) -> bool:
    """Async wrapper for send_scan_complete_email_sync."""
    return await asyncio.to_thread(
        send_scan_complete_email_sync,
        to_email,
        username,
        target,
        scan_kind,
        status,
        finding_counts,
        score,
        duration_seconds,
        scan_id,
        error,
    )
