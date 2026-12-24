"""Client advisory mails for vulnwatch.

Clients have To and CC addresses and assets (servers and websites). Each asset lists the
watchlist rules (software) it runs. When the poller sends a HIGH (9+) or KEV alert for a rule
that one of a client's assets runs, a draft mail is created for that client. An admin reviews
the draft on the dashboard and sends it with one click from our own mailbox (Zoho SMTP).

Nothing here sends mail on its own: drafts are only sent from the dashboard.
"""
import json
import os
import re
import smtplib
import ssl
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid

DRAFT_MIN_SCORE = 9.0   # HIGH tier; KEV alerts always make a draft
DRAFT_LOOKBACK_DAYS = 7  # alerts older than this never make a draft automatically

EMAIL_RE = re.compile(r"^[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+$")


def smtp_cfg():
    return {"host": os.environ.get("VULNWATCH_CLIENTMAIL_HOST", "smtp.zoho.com"),
            "port": int(os.environ.get("VULNWATCH_CLIENTMAIL_PORT", "465") or 465),
            "user": os.environ.get("VULNWATCH_CLIENTMAIL_USER", ""),
            "password": os.environ.get("VULNWATCH_CLIENTMAIL_PASSWORD", ""),
            "from": os.environ.get("VULNWATCH_CLIENTMAIL_FROM", "") or os.environ.get("VULNWATCH_CLIENTMAIL_USER", ""),
            "name": os.environ.get("VULNWATCH_CLIENTMAIL_NAME", ""),
            "bcc_self": os.environ.get("VULNWATCH_CLIENTMAIL_BCC_SELF", "0") == "1"}


def configured():
    c = smtp_cfg()
    return bool(c["user"] and c["password"] and c["from"])


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def parse_emails(text):
    """Comma, semicolon, space or newline separated list -> (valid list without duplicates, invalid list)."""
    good, bad, seen = [], [], set()
    for part in re.split(r"[,;\s]+", text or ""):
        p = part.strip().strip("<>").lower()
        if not p:
            continue
        if EMAIL_RE.match(p) and len(p) <= 200:
            if p not in seen:
                seen.add(p)
                good.append(p)
        else:
            bad.append(part.strip())
    return good, bad


def asset_label(a):
    kind = "Website" if a["kind"] == "website" else "Server"
    return f"{kind}: {a['name']}" + (f" ({a['detail']})" if a["detail"] else "")


def compose(client, cve, assets, rule, kev=None, signature=""):
    """Subject and plain text body of an advisory for one client and one CVE."""
    score = cve["score"]
    sev = ("Critical" if score is not None and score >= 9 else "High" if score is not None and score >= 7
           else "Medium" if score is not None and score >= 4 else "not yet scored")
    score_txt = f"CVSS {score:.1f} ({sev})" if score is not None else "CVSS not yet published"
    names = [a["name"] for a in assets]
    where = names[0] if len(names) == 1 else f"{len(names)} of your systems"
    subject = f"Security advisory: {cve['cve_id']} in {rule} ({score_txt.split(' (')[0]}) affects {where}"
    if kev:
        subject = f"Exploited vulnerability: {cve['cve_id']} in {rule} affects {where}"
    desc = (cve["description"] or "").strip()
    if len(desc) > 900:
        desc = desc[:900].rsplit(" ", 1)[0] + " ..."
    refs = []
    try:
        refs = [u for u in json.loads(cve["refs"] or "[]") if isinstance(u, str)][:4]
    except Exception:
        pass
    lines = [f"Hello {client['name']} team,", "",
             f"A new vulnerability has been published in {rule}, which runs on the systems below. "
             "We are sharing the details so the update can be planned.", "",
             f"Vulnerability: {cve['cve_id']}"]
    if cve["title"]:
        lines.append(f"Title: {cve['title']}")
    lines.append(f"Severity: {score_txt}")
    if kev:
        lines.append("Exploitation: listed by CISA as exploited in the wild"
                     + (f" (added {kev.get('dateAdded')})" if kev.get("dateAdded") else ""))
    lines += ["", "Affected systems:"] + [f"- {asset_label(a)}" for a in assets]
    lines += ["", "Details:", desc or "See the references below.", "",
              "Recommended action:",
              f"Update {rule} to the fixed version given in the vendor advisory. "
              "Reply to this mail with a suitable maintenance window and our team will apply the update.", "",
              "References:", f"- https://www.cve.org/CVERecord?id={cve['cve_id']}"] + [f"- {u}" for u in refs]
    lines += ["", signature or "Regards,\nSupport Team"]
    return subject, "\n".join(lines) + "\n"


def asset_rules(a):
    try:
        return set(json.loads(a["rules"] or "[]"))
    except Exception:
        return set()


def matching_assets(db, client_id, rule):
    rows = db.execute("SELECT * FROM assets WHERE client_id=? ORDER BY kind, name", (client_id,)).fetchall()
    return [a for a in rows if rule in asset_rules(a)]


def create_draft(db, client, cve_id, rule=None, assets=None, signature="", force=False):
    """Make (or, with force, remake) the draft for one client and CVE. Returns the mail id or None."""
    cve = db.execute("SELECT * FROM cves WHERE cve_id=?", (cve_id,)).fetchone()
    if not cve:
        return None
    rule = rule or cve["rule"]
    if assets is None:
        assets = matching_assets(db, client["id"], rule) if rule else []
    if not assets:
        assets = db.execute("SELECT * FROM assets WHERE client_id=? ORDER BY kind, name", (client["id"],)).fetchall()
    k = db.execute("SELECT info FROM kev WHERE cve_id=?", (cve_id,)).fetchone()
    kev = json.loads(k[0]) if k and k[0] else None
    subject, body = compose(client, cve, assets, rule or "your software", kev, signature)
    old = db.execute("SELECT id, status FROM client_mails WHERE client_id=? AND cve_id=?", (client["id"], cve_id)).fetchone()
    if old and (not force or old["status"] == "sent"):
        return old["id"]
    vals = (subject, body, client["to_emails"], client["cc_emails"] or "", json.dumps([a["name"] for a in assets]),
            rule or "", cve["score"], now_iso())
    if old:
        db.execute("UPDATE client_mails SET status='draft', subject=?, body=?, to_emails=?, cc_emails=?, assets=?, rule=?, "
                   "score=?, created_at=?, error=NULL WHERE id=?", vals + (old["id"],))
        db.commit()
        return old["id"]
    db.execute("INSERT INTO client_mails (client_id, client_name, cve_id, status, subject, body, to_emails, cc_emails, assets, "
               "rule, score, created_at) VALUES (?,?,?,'draft',?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING",
               (client["id"], client["name"], cve_id) + vals)
    db.commit()
    r = db.execute("SELECT id FROM client_mails WHERE client_id=? AND cve_id=?", (client["id"], cve_id)).fetchone()
    return r[0] if r else None


def make_drafts(db, signature=""):
    """Called by the poller after each run: one draft per client for each new HIGH or KEV alert
    whose rule one of the client's assets runs. Only alerts sent after the asset was added count."""
    cutoff = datetime.fromtimestamp(datetime.now(timezone.utc).timestamp() - DRAFT_LOOKBACK_DAYS * 86400, timezone.utc).isoformat()
    alerts = db.execute("SELECT a.cve_id, a.kind, a.rule arule, a.score ascore, a.sent_at, c.rule crule FROM alerts a "
                        "JOIN cves c USING(cve_id) WHERE a.sent_at>=? AND (a.kind='kev' OR a.score>=?)",
                        (cutoff, DRAFT_MIN_SCORE)).fetchall()
    if not alerts:
        return 0
    clients = db.execute("SELECT * FROM clients WHERE active=1").fetchall()
    assets = db.execute("SELECT * FROM assets").fetchall()
    made = 0
    for al in alerts:
        rule = al["crule"] or al["arule"]
        if not rule:
            continue
        for cl in clients:
            hit = [a for a in assets if a["client_id"] == cl["id"] and rule in asset_rules(a)
                   and (a["created_at"] or "") <= (al["sent_at"] or "")]
            if not hit:
                continue
            if db.execute("SELECT 1 FROM client_mails WHERE client_id=? AND cve_id=?", (cl["id"], al["cve_id"])).fetchone():
                continue
            if create_draft(db, cl, al["cve_id"], rule, hit, signature):
                made += 1
    return made


def send(mail, sent_by=""):
    """Send one draft row (dict-like) over SMTP. Raises on failure."""
    c = smtp_cfg()
    if not configured():
        raise RuntimeError("Client mail SMTP is not configured (VULNWATCH_CLIENTMAIL_USER, _PASSWORD, _FROM)")
    to, bad_to = parse_emails(mail["to_emails"])
    cc, bad_cc = parse_emails(mail["cc_emails"])
    if bad_to or bad_cc:
        raise ValueError("Invalid address: " + ", ".join(bad_to + bad_cc))
    if not to:
        raise ValueError("No To address")
    msg = EmailMessage()
    msg["Subject"] = mail["subject"]
    msg["From"] = formataddr((c["name"], c["from"])) if c["name"] else c["from"]
    msg["To"] = ", ".join(to)
    if cc:
        msg["Cc"] = ", ".join(cc)
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain=c["from"].split("@")[-1])
    msg.set_content(mail["body"])
    rcpt = to + cc + ([c["from"]] if c["bcc_self"] else [])
    if c["port"] == 465:
        srv = smtplib.SMTP_SSL(c["host"], 465, timeout=30, context=ssl.create_default_context())
    else:
        srv = smtplib.SMTP(c["host"], c["port"], timeout=30)
        srv.starttls(context=ssl.create_default_context())
    with srv:
        srv.login(c["user"], c["password"])
        srv.send_message(msg, from_addr=c["from"], to_addrs=rcpt)
    return to, cc
