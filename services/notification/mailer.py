from email.message import EmailMessage

import aiosmtplib

from . import config


async def send_mail(pool, to: list[str], subject: str, body: str, attachments: list[tuple[str, str, str]] | None = None):
    """attachments = [(filename, content, 'maintype/subtype')]."""
    c = await config.smtp_conf(pool)
    if not c["host"] or not c["from_addr"]:
        raise RuntimeError("SMTP non configurato (Amministrazione > SMTP)")
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = c["from_addr"], ", ".join(to), subject
    msg.set_content(body)
    for name, content, mime in attachments or []:
        main, _, sub = mime.partition("/")
        msg.add_attachment(content.encode("utf-8"), maintype=main, subtype=sub, filename=name)
    await aiosmtplib.send(msg, hostname=c["host"], port=c["port"], use_tls=c["security"] == "ssl",
                          start_tls=c["security"] == "starttls", username=c["username"] or None,
                          password=c["password"] or None, timeout=30)
