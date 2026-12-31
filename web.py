#!/usr/bin/env python3
"""vulnwatch dashboard: browse stored CVEs, edit the watchlist, link WhatsApp.

Standard library only. Reads the same SQLite DB the poller writes.
Users log in with their own email and a one-time code mailed to it (sender VULNWATCH_SMTP_FROM).
Anyone can register (email verified by code) as a member; VULNWATCH_ADMIN_EMAILS are admins.
Members can read everything; only admins change the watchlist, channels, WhatsApp and users.
"""
import argparse
import csv
import gzip
import hashlib
import hmac
import html
import io
import json
import os
import secrets
import smtplib
import ssl
import sys
import threading
import time
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vulnwatch as vw  # noqa: E402
import dbcompat  # noqa: E402
import clientmail  # noqa: E402

E = html.escape
TIER_SQL = ("CASE WHEN score IS NULL THEN 'UNSCORED' WHEN score>=9 THEN 'HIGH' WHEN score>=8 THEN 'AVERAGE' "
            "WHEN score>=7 THEN 'WARNING' ELSE 'LOW' END")
TIER_COLOR = {"HIGH": "#dc3c3d", "AVERAGE": "#f18a59", "WARNING": "#fbb315", "LOW": "#5f5f5f", "UNSCORED": "#5f5f5f"}
TIER_LABEL = {"HIGH": "High", "AVERAGE": "Average", "WARNING": "Warning", "LOW": "Below 7", "UNSCORED": "Awaiting score"}
PAGE_SIZE = 50
SESSION_HOURS = 12

CFG = {}
DB_PATH = ""
SECRET = b""
ADMIN_EMAILS = set()
CUR = threading.local()  # the logged-in user of the request being served
SMTP = {}
OTP_TTL = 600          # seconds a code stays valid
OTP_MAX_TRIES = 5
OTP_RESEND = 60        # seconds between two codes for the same address
OTP_DIGITS = 5         # short, so wrong codes are also limited per address, see OTP_MAX_FAILS
OTP_MAX_FAILS = 10     # wrong codes per address in 24 hours; browsers that logged in before are exempt
DEVICE_DAYS = 90       # how long a browser counts as "logged in before"
OTP_FAILS = {}         # email -> times of wrong codes in the last 24 hours
# A code belongs to the browser that asked for it (challenge id in the vwc cookie). Somebody else asking for a
# code for the same address, or guessing, does not use up or replace the real user's code.
OTPS = {}              # challenge id -> {"email", "h": hmac of code, "exp": ts, "tries": n, "register": name}
OTP_SENT = {}          # email -> ts of the last code mailed, for the resend cooldown
OTP_LOCK = threading.Lock()


# ---------------------------------------------------------------- helpers

def db():
    return dbcompat.connect(DB_PATH, rows=True)


def meta(c, key, default=None):
    r = c.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return r[0] if r else default


def set_meta(c, key, value):
    c.execute("INSERT INTO meta (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))
    c.commit()


def same_rule(c, body):
    """True when the watchlist already has a rule that matches exactly the same things."""
    key = lambda b: {k: v for k, v in b.items() if k != "name"}
    return any(key(json.loads(r[0])) == key(body) for r in c.execute("SELECT body FROM rules").fetchall())


def watched_count(c):
    return c.execute("SELECT count(*) FROM cves WHERE rule IS NOT NULL").fetchone()[0]


def tier_of(score):
    if score is None:
        return "UNSCORED"
    if score >= 9:
        return "HIGH"
    if score >= 8:
        return "AVERAGE"
    if score >= 7:
        return "WARNING"
    return "LOW"


def _tz():
    """Display timezone from VULNWATCH_TZ_OFFSET (default +05:30 IST, no DST) and VULNWATCH_TZ_NAME."""
    raw = os.environ.get("VULNWATCH_TZ_OFFSET", "+05:30").strip()
    sign = -1 if raw.startswith("-") else 1
    h, _, m = raw.lstrip("+-").partition(":")
    return timezone(sign * timedelta(hours=int(h or 0), minutes=int(m or 0))), os.environ.get("VULNWATCH_TZ_NAME", "IST")


TZ, TZ_NAME = _tz()
# Optional branding. Empty = plain "vulnwatch" everywhere.
BRAND = os.environ.get("VULNWATCH_BRAND", "").strip()[:60]           # your organisation, on the login page and in the code mail
SITE_URL = os.environ.get("VULNWATCH_URL", "").strip().rstrip("/")   # public address of the dashboard, in the code mail


def to_local(iso):
    """Parse a stored UTC timestamp (2026-12-17T14:16:58.016Z, +00:00 or naive) into local time; None if unparseable."""
    if not iso:
        return None
    t = iso.strip().replace("Z", "+00:00")
    if len(t) == 10:  # bare date (KEV date_added): keep as is
        return None
    try:
        d = datetime.fromisoformat(t)
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(TZ)


def short_time(iso):
    d = to_local(iso)
    if d is None:
        return E((iso or "")[:16].replace("T", " "))
    return E(d.strftime("%Y-%m-%d %H:%M"))


def short_date(iso):
    d = to_local(iso)
    return E(d.strftime("%Y-%m-%d") if d else (iso or "")[:10])


def qs(params, **over):
    p = {k: v for k, v in params.items() if v not in (None, "", [])}
    p.update({k: v for k, v in over.items()})
    p = {k: v for k, v in p.items() if v not in (None, "")}
    return "?" + urllib.parse.urlencode(p, doseq=True)


def wa_cfg():
    with db() as c:
        return vw.effective_cfg(CFG, c).get("notify", {}).get("whatsapp", {})


def wa_call(method, path, body=None, raw=False):
    wa = wa_cfg()
    base = (wa.get("base_url") or "").rstrip("/")
    if not base:
        raise RuntimeError("WhatsApp gateway not configured (notify.whatsapp.base_url)")
    key = os.environ.get("VULNWATCH_WA_API_KEY") or wa.get("api_key", "")
    data = json.dumps(body).encode() if body is not None else None
    h = {"User-Agent": vw.UA}
    if key:
        h["X-Api-Key"] = key
    if data:
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(base + path, data=data, headers=h, method=method)
    with urllib.request.urlopen(req, timeout=20) as r:
        b = r.read()
        return (b, r.headers.get("Content-Type", "")) if raw else (json.loads(b) if b else None)


# ---------------------------------------------------------------- layout

CSS = """
:root{--side:#161a33;--side2:#0f1226;--side-t:#c5c9de;--side-h:#ffffff;--acc:#4f46e5;--acc-t:#3b35c3;
--bg:#eef0f4;--card:#fff;--line:#e5e7eb;--grid:#e7e7e7;--axis:#c2c2c2;--t1:#191919;--t2:#666;--top:#1b1f3b}
*{box-sizing:border-box}html,body{margin:0}body{background:var(--bg);color:var(--t1);
font:14px/1.5 "Source Sans 3","Source Sans Pro",system-ui,-apple-system,Segoe UI,Roboto,sans-serif;font-variant-numeric:tabular-nums}
a{color:var(--acc-t);text-decoration:none}a:hover{text-decoration:underline}
.side{position:fixed;inset:0 auto 0 0;width:236px;background:var(--side);color:var(--side-t);overflow-y:auto;z-index:5}
.brand{display:flex;align-items:center;gap:10px;height:64px;padding:0 22px;color:#fff;font-size:21px;font-weight:600;letter-spacing:.2px}
.brand svg{width:26px;height:26px}
.side h6{margin:0;padding:18px 22px 8px;font-size:11px;font-weight:600;letter-spacing:.8px;color:#8a8fb0;background:var(--side2)}
.side a{display:flex;align-items:center;gap:12px;padding:11px 22px;color:var(--side-t);font-size:14.5px;border-left:3px solid transparent}
.side a:hover{background:rgba(255,255,255,.05);text-decoration:none;color:#fff}
.side a.on{background:rgba(255,255,255,.08);color:#fff;border-left-color:var(--acc);font-weight:600}
.side a svg{width:17px;height:17px;flex:none;opacity:.9}
.wrap{margin-left:236px;min-height:100vh}
.topbar{height:64px;background:#fff;border-bottom:1px solid var(--line);display:flex;align-items:center;padding:0 26px;gap:14px;position:sticky;top:0;z-index:4}
.topbar h1{margin:0;font-size:24px;font-weight:500;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.topbar .user{flex:none}.topbar h1 small{font-size:15px;color:var(--t2);font-style:italic;font-weight:400;margin-left:6px}
.topbar .user{margin-left:auto;display:flex;align-items:center;gap:10px;color:var(--t2);font-size:13px}
.topbar .av{width:30px;height:30px;border-radius:50%;background:var(--acc);color:#fff;display:grid;place-items:center;font-weight:600}
main{padding:22px 26px 40px}
.card{background:var(--card);border-top:3px solid var(--top);border-radius:3px;box-shadow:0 1px 2px rgba(16,24,40,.06);margin-bottom:22px}
.card>.hd{display:flex;align-items:center;gap:10px;padding:13px 18px;border-bottom:1px solid var(--line)}
.card>.hd h2{margin:0;font-size:17px;font-weight:500}.card>.hd .r{margin-left:auto}
.card>.bd{padding:16px 18px}.card>.bd.flush{padding:0 8px 8px}
.row{display:grid;gap:22px}.c2{grid-template-columns:minmax(0,2.2fr) minmax(0,1fr)}.c2e{grid-template-columns:1fr 1fr}
@media(max-width:1100px){.c2,.c2e{grid-template-columns:1fr}.side{width:200px}.wrap{margin-left:200px}}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin-bottom:22px}
.tile{background:#fff;border-radius:3px;box-shadow:0 1px 2px rgba(16,24,40,.06);display:flex;align-items:stretch;overflow:hidden}
.tile .ic{width:46px;display:grid;place-items:center;color:#fff;font-weight:700;font-size:13px;flex:none}
.tile .tx{padding:10px 14px}.tile .k{color:var(--t2);font-size:12.5px;text-transform:uppercase;letter-spacing:.3px}
.tile .v{font-size:26px;font-weight:600;line-height:1.2}.tile a{color:inherit}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:10px 10px;vertical-align:top}
th{font-weight:600;font-size:13.5px;border-bottom:2px solid var(--line);white-space:nowrap}
td{border-top:1px solid var(--line)}td.num,th.num{text-align:right;white-space:nowrap}
tr.desc td{border-top:0;padding-top:0;color:#444;font-size:13.5px}
.sev{display:inline-block;border-radius:3px;padding:1px 7px;font-size:12px;font-weight:700;white-space:nowrap;line-height:1.6}
.sev.HIGH{background:#dc3c3d;color:#fff}.sev.AVERAGE{background:#f18a59;color:#0b0b0b}.sev.WARNING{background:#fbb315;color:#0b0b0b}
.sev.LOW,.sev.UNSCORED,.sev.NA{background:#d9dce3;color:#333}.sev.KEV{background:#7a1f1f;color:#fff}.sev.SENT{background:#2e8b57;color:#fff}.sev.YES{background:#dc3c3d;color:#fff}
.sev.EPSS{background:#4f46e5;color:#fff}
.cnt{display:inline-grid;place-items:center;min-width:20px;height:20px;border-radius:10px;background:#1b1f3b;color:#fff;font-size:11px;font-weight:700;margin-right:6px;padding:0 5px}
.chip{display:inline-block;border:1.5px solid #6b63f0;color:var(--acc-t);border-radius:14px;padding:2px 11px;font-size:13px;margin:0 6px 8px 0;font-weight:500;background:#fff}
.chip:hover{background:#f1f0fe;text-decoration:none}
.tag{display:inline-block;background:#eef0f4;border:1px solid var(--line);border-radius:3px;padding:0 7px;font-size:12px;margin:2px 4px 2px 0;color:#333}
.muted{color:var(--t2)}.small{font-size:12.5px}
input,select,textarea{background:#fff;color:var(--t1);border:1px solid #cfd3dc;border-radius:3px;padding:8px 10px;font:inherit}
input:focus,select:focus,textarea:focus{outline:2px solid #c7c4fb;border-color:var(--acc)}
textarea{width:100%;font-family:ui-monospace,Menlo,monospace;font-size:12.5px}
button,.btn{cursor:pointer;background:var(--acc);border:1px solid var(--acc);color:#fff;border-radius:3px;padding:8px 14px;display:inline-block;font:inherit;font-weight:500}
button:hover,.btn:hover{background:#4338ca;text-decoration:none}
button.ghost,.btn.ghost{background:#f6f7f9;color:#333;border-color:#cfd3dc}button.ghost:hover,.btn.ghost:hover{background:#eceef2}
button.danger{background:#fff;border-color:#dc3c3d;color:#a32021}
form.filters{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
details.custom{display:inline-block}details.custom summary{list-style:none;margin:0;color:inherit;font-size:inherit}
details.custom summary::-webkit-details-marker{display:none}
details.custom[open]{display:inline-flex;gap:8px;align-items:center}
.custompop{display:inline-flex;flex-wrap:wrap;gap:8px;align-items:center;margin:0}
.custompop label{display:flex;gap:6px;align-items:center;font-size:13px}
.searchbar{display:flex;gap:0}.searchbar input{flex:1;border-radius:3px 0 0 3px;font-size:15px;padding:10px 12px}.searchbar button{border-radius:0 3px 3px 0;padding:10px 20px}
.adv{display:flex;flex-wrap:wrap;gap:8px 14px;align-items:center;margin-top:12px;font-size:13.5px}
.adv label{display:inline-flex;align-items:center;gap:5px}
.pager{display:flex;gap:14px;align-items:center;padding:12px 10px 4px}
.legend{display:flex;gap:16px;color:var(--t2);font-size:12.5px;margin-bottom:6px}.legend span{display:flex;align-items:center;gap:6px}
.legend i{display:inline-block;width:11px;height:11px;border-radius:3px}
#tip{position:fixed;pointer-events:none;background:#1b1f3b;color:#fff;border-radius:4px;padding:7px 10px;font-size:12px;display:none;z-index:9;white-space:pre;box-shadow:0 4px 12px rgba(0,0,0,.2)}
.bars .hit{fill:transparent}.bars g:hover .hit{fill:rgba(27,31,59,.05)}
.hbar{height:9px;border-radius:0 4px 4px 0;background:#4f46e5}
.flash{background:#ecfdf3;border:1px solid #abefc6;color:#05603a;padding:10px 14px;border-radius:3px;margin-bottom:18px}
.flash.err{background:#fef3f2;border-color:#fecdca;color:#912018}
body.busy,body.busy button{cursor:progress}body.busy form button{opacity:.55}
details summary{cursor:pointer;color:var(--t2);font-size:12.5px;margin-top:8px}
.metrics{display:flex;flex-wrap:wrap;border-bottom:1px solid var(--line)}
.metrics>div{padding:12px 18px;display:flex;align-items:center;gap:10px;font-size:15px;border-right:1px solid var(--line)}
.metrics>div.on{box-shadow:inset 0 3px 0 var(--top)}
.vec{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:10px;padding:16px 18px}
.vec>div{border:1px solid var(--line);border-radius:3px;padding:9px 12px;display:flex;align-items:center;justify-content:space-between;font-size:14.5px;background:#fafbfc}
dl.kv{margin:0;display:grid;grid-template-columns:auto 1fr;gap:6px 12px}dl.kv dt{font-weight:600}dl.kv dd{margin:0;overflow-wrap:anywhere}
ul.refs{margin:0;padding-left:18px}ul.refs li{margin:3px 0;overflow-wrap:anywhere}
.timeline{border-left:2px solid var(--line);margin-left:8px;padding-left:16px}
.timeline .ev{position:relative;padding:4px 0 12px}.timeline .ev:before{content:"";position:absolute;left:-22px;top:9px;width:10px;height:10px;border-radius:50%;background:var(--acc);border:2px solid #fff}
.login{min-height:100vh;display:grid;place-items:center;background:var(--side)}
.login .card{width:400px}.authtabs{display:grid;grid-template-columns:1fr 1fr;gap:0;margin:-4px 0 18px;border:1px solid #d9dbe6;border-radius:8px;overflow:hidden}.authtabs a{padding:11px 0;text-align:center;font-weight:600;font-size:15px;color:#4b5068;text-decoration:none;background:#f6f7fb}.authtabs a.on{background:#4f46e5;color:#fff}.btn-alt{display:block;width:100%;box-sizing:border-box;margin-top:14px;padding:11px 0;text-align:center;font-weight:600;font-size:15px;border:2px solid #4f46e5;border-radius:8px;color:#4f46e5;text-decoration:none;background:#fff}.btn-alt:hover{background:#eef0ff}
"""

JS = """
const tip=document.getElementById('tip');
document.querySelectorAll('[data-tip]').forEach(el=>{
 el.addEventListener('mousemove',e=>{tip.textContent=el.dataset.tip;tip.style.display='block';
  tip.style.left=Math.min(e.clientX+14,innerWidth-tip.offsetWidth-8)+'px';tip.style.top=(e.clientY+14)+'px'});
 el.addEventListener('mouseleave',()=>tip.style.display='none');});
let busy=false;
document.addEventListener('submit',e=>{
 if(e.defaultPrevented||e.target.method!=='post')return;
 if(busy){e.preventDefault();return;}
 busy=true;document.body.classList.add('busy');});
addEventListener('pageshow',()=>{busy=false;document.body.classList.remove('busy');});
"""

ICON = {
    "dash": '<path d="M3 11l9-8 9 8v10h-6v-6H9v6H3z"/>',
    "shield": '<path d="M12 2l8 3v6c0 5-3.5 9.5-8 11-4.5-1.5-8-6-8-11V5z"/>',
    "list": '<path d="M4 5h16v3H4zM4 10.5h16v3H4zM4 16h16v3H4z"/>',
    "bug": '<path d="M12 5a4 4 0 014 4v1h3v2h-3v2h3v2h-3a4 4 0 01-8 0H5v-2h3v-2H5v-2h3V9a4 4 0 014-4z"/>',
    "fire": '<path d="M12 2s5 4.5 5 10a5 5 0 01-10 0c0-2.5 1.5-4 1.5-4S9 11 11 11c0-4 1-9 1-9z"/>',
    "eye": '<path d="M12 5c5 0 9 5 9 7s-4 7-9 7-9-5-9-7 4-7 9-7zm0 4a3 3 0 100 6 3 3 0 000-6z"/>',
    "bell": '<path d="M12 3a6 6 0 016 6v4l2 3H4l2-3V9a6 6 0 016-6zm-2 15h4a2 2 0 01-4 0z"/>',
    "send": '<path d="M3 11l18-8-7 18-2-7z"/>',
    "plug": '<path d="M8 2h2v5h4V2h2v5h2v4a6 6 0 01-5 5.9V22h-2v-5.1A6 6 0 016 11V7h2z"/>',
    "gear": '<path d="M12 8a4 4 0 110 8 4 4 0 010-8zm-1-6h2l.5 3 2 1 2.5-1.8 1.4 1.4L17.6 8l1 2 3 .5v2l-3 .5-1 2 1.8 2.5-1.4 1.4-2.5-1.8-2 1-.5 3h-2l-.5-3-2-1-2.5 1.8-1.4-1.4L6.4 16l-1-2-3-.5v-2l3-.5 1-2-1.8-2.5 1.4-1.4L8.5 6l2-1z"/>',
    "out": '<path d="M10 3h9v18h-9v-2h7V5h-7zM3 12l5-5v3h7v4H8v3z"/>',
}


FAVICON = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
           '<rect width="64" height="64" rx="14" fill="#161a33"/>'
           '<path d="M32 9l19 7v14c0 12-8.3 22.6-19 26-10.7-3.4-19-14-19-26V16z" fill="#4f46e5"/>'
           '<rect x="29" y="20" width="6" height="19" rx="3" fill="#fff"/><circle cx="32" cy="46" r="3.6" fill="#fff"/></svg>')
FAV_LINK = '<link rel="icon" type="image/svg+xml" href="/favicon.svg">'


def icon(name):
    return f'<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">{ICON[name]}</svg>'


NAV_MAIN = [("/", "Dashboard", "dash"), ("/cves", "Vulnerabilities", "shield"), ("/vendors", "Vendors & Products", "list"),
            ("/weaknesses", "Weaknesses", "bug"), ("/kev", "Exploited (KEV)", "fire")]
NAV_SET = [("/watchlist", "Watchlist", "eye"), ("/activity", "Alerts sent", "bell"), ("/channels", "Channels", "plug"),
           ("/status", "Status & WhatsApp", "send")]


def page(title, body, active="/", flash=None, err=False, subtitle=""):
    def links(items):
        return "".join(f'<a href="{h}" class="{"on" if h == active else ""}">{icon(i)}{n}</a>' for h, n, i in items)
    user = getattr(CUR, "email", "")
    settings = NAV_SET + ([("/clients", "Clients", "list"), ("/clientmails", "Client mails", "send"), ("/users", "Users", "gear")] if is_admin() else [])
    fl = f'<div class="flash{" err" if err else ""}">{E(flash)}</div>' if flash else ""
    sub = f"<small>{E(subtitle)}</small>" if subtitle else ""
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{E(title)} · vulnwatch</title>{FAV_LINK}
<style>{CSS}</style></head><body>
<aside class="side"><div class="brand">{icon('shield')}vulnwatch</div>
<h6>MAIN NAVIGATION</h6>{links(NAV_MAIN)}<h6>SETTINGS</h6>{links(settings)}
<a href="/logout">{icon('out')}Logout</a></aside>
<div class="wrap"><div class="topbar"><h1>{E(title)}{sub}</h1>
<div class="user"><span>Times in {TZ_NAME}</span><span class="av">{E(user[:1].upper())}</span>{E(user)}
<span class="sev {"EPSS" if is_admin() else "NA"}">{"admin" if is_admin() else "member"}</span></div></div>
<main>{fl}{body}</main></div><div id="tip"></div><script>{JS}</script></body></html>"""


def is_admin():
    return getattr(CUR, "role", "") == "admin"


def card(title, body, right="", flush=False):
    return (f'<div class="card"><div class="hd"><h2>{title}</h2><span class="r">{right}</span></div>'
            f'<div class="bd{" flush" if flush else ""}">{body}</div></div>')


def badge(score):
    t = tier_of(score)
    if score is None:
        return '<span class="sev UNSCORED" title="No CVSS score published yet by the vendor, CISA or NVD">Awaiting score</span>'
    s = f"{score:.1f}"
    return f'<span class="sev {t}">{s} {TIER_LABEL[t]}</span>'


def kev_badge():
    return ' <span class="sev KEV" title="CISA Known Exploited Vulnerability">KEV</span>'


# ---------------------------------------------------------------- chart

def stacked_bars(days, series, ticks=None, every=5):
    """days: bucket labels (dates or hours); series: {tier: [counts]} for HIGH/AVERAGE/WARNING.
    ticks: short axis labels per bucket; every: label every n-th bucket."""
    ticks = ticks or [d[5:] for d in days]
    order = ["WARNING", "AVERAGE", "HIGH"]  # bottom to top
    totals = [sum(series[t][i] for t in order) for i in range(len(days))]
    top = max(totals + [1])
    step = 5 if top <= 25 else 10 if top <= 60 else 25 if top <= 150 else 50 if top <= 300 else 100
    ymax = ((top + step - 1) // step) * step
    W, H, L, R, T, B = 920, 240, 38, 8, 10, 24
    pw, ph = W - L - R, H - T - B
    bw = pw / len(days)
    bar = max(4.0, bw * 0.62)
    out = [f'<svg viewBox="0 0 {W} {H}" width="100%" role="img" aria-label="CVEs per day by tier" class="bars">']
    for v in range(0, ymax + 1, step):
        y = T + ph - v / ymax * ph
        out.append(f'<line x1="{L}" x2="{W - R}" y1="{y:.1f}" y2="{y:.1f}" stroke="{"#c2c2c2" if v == 0 else "#e7e7e7"}" stroke-width="1"/>')
        out.append(f'<text x="{L - 6}" y="{y + 4:.1f}" fill="#666" font-size="11" text-anchor="end">{v}</text>')
    for i, d in enumerate(days):
        x = L + i * bw + (bw - bar) / 2
        y = T + ph
        parts = []
        tip = [f"{d}: {totals[i]} CVEs"] + [f"{TIER_LABEL[t]}: {series[t][i]}" for t in reversed(order)]
        segs = [(t, series[t][i]) for t in order if series[t][i] > 0]
        for j, (t, n) in enumerate(segs):
            h = n / ymax * ph
            gap = 2 if j > 0 else 0
            y0 = y - h
            hh = max(h - gap, 1)
            if j == len(segs) - 1:
                r = min(4, bar / 2, hh)
                parts.append(f'<path d="M{x:.1f},{y - gap:.1f} V{y0 + r:.1f} Q{x:.1f},{y0:.1f} {x + r:.1f},{y0:.1f} '
                             f'H{x + bar - r:.1f} Q{x + bar:.1f},{y0:.1f} {x + bar:.1f},{y0 + r:.1f} V{y - gap:.1f} Z" fill="{TIER_COLOR[t]}"/>')
            else:
                parts.append(f'<rect x="{x:.1f}" y="{y0:.1f}" width="{bar:.1f}" height="{hh:.1f}" fill="{TIER_COLOR[t]}"/>')
            y = y0
        out.append(f'<g data-tip="{E(chr(10).join(tip))}"><rect class="hit" x="{L + i * bw:.1f}" y="{T}" width="{bw:.1f}" height="{ph}"/>{"".join(parts)}</g>')
        if i % every == 0 or i == len(days) - 1:
            out.append(f'<text x="{L + i * bw + bw / 2:.1f}" y="{H - 6}" fill="#666" font-size="11" text-anchor="middle">{E(ticks[i])}</text>')
    out.append("</svg>")
    legend = '<div class="legend">' + "".join(
        f'<span><i style="background:{TIER_COLOR[t]}"></i>{TIER_LABEL[t]}</span>' for t in ["HIGH", "AVERAGE", "WARNING"]) + "</div>"
    table = ("<details><summary>Show as table</summary><table><tr><th>Period</th><th class=num>High</th><th class=num>Average</th>"
             "<th class=num>Warning</th><th class=num>Total</th></tr>" + "".join(
                 f"<tr><td>{d}</td><td class=num>{series['HIGH'][i]}</td><td class=num>{series['AVERAGE'][i]}</td>"
                 f"<td class=num>{series['WARNING'][i]}</td><td class=num>{totals[i]}</td></tr>" for i, d in enumerate(days)) +
             "</table></details>")
    return legend + "".join(out) + table


# ---------------------------------------------------------------- pages

def scope_where(scope):
    return "rule IS NOT NULL AND state='PUBLISHED'" if scope == "watched" else "state='PUBLISHED'"


def vendors_cell(prods, limit=3):
    vs, ps = [], []
    for v, p in prods:
        if v and v not in vs and v not in ("n/a", "unknown"):
            vs.append(v)
        if p and p not in ps and p not in ("n/a", "unknown"):
            ps.append(p)

    def fmt(items, key, extra=None):
        if not items:
            return '<span class="muted">n/a</span>'
        shown = ", ".join(
            f'<a href="/cves?{key}={urllib.parse.quote(x)}">{E(x.replace("_", " ").title())}</a>' for x in items[:limit])
        more = f" <i>and {len(items) - limit} more</i>" if len(items) > limit else ""
        return f'<span class="cnt">{len(items)}</span>{shown}{more}'
    return fmt(vs, "vendor"), fmt(ps, "product")


def cve_rows(rows, show_desc=True):
    out = []
    for r in rows:
        prods = json.loads(r["products"] or "[]")
        v, p = vendors_cell(prods)
        k = kev_badge() if r["inkev"] else ""
        ep = f' <span class="sev EPSS" title="EPSS">EPSS {r["epss"] * 100:.0f}%</span>' if r["epss"] is not None and r["epss"] >= 0.1 else ""
        out.append(f'<tr><td style="white-space:nowrap"><a href="/cve/{E(r["cve_id"])}">{E(r["cve_id"])}</a></td><td>{v}</td><td>{p}</td>'
                   f'<td class="muted" style="white-space:nowrap">{short_date(r["published"])}</td>'
                   f'<td class="num">{badge(r["score"])}{k}{ep}</td></tr>')
        if show_desc:
            d = r["description"] or r["title"] or ""
            if len(d) > 420:
                d = d[:420].rsplit(" ", 1)[0] + " …"
            rule = f' <span class="tag">{E(r["rule"])}</span>' if r["rule"] else ""
            out.append(f'<tr class="desc"><td colspan=5>{E(d)}{rule}</td></tr>')
    return "".join(out)


CVE_HEAD = '<tr><th>CVE</th><th>Vendors</th><th>Products</th><th>Published</th><th class=num>CVSS</th></tr>'


RANGES = [("1h", "1 hour", 1), ("6h", "6 hours", 6), ("12h", "12 hours", 12), ("1d", "1 day", 24),
          ("3d", "3 days", 72), ("7d", "7 days", 168), ("30d", "30 days", 720), ("90d", "90 days", 2160)]
MIN_TIERS = [("", "Any score"), ("7", "Warning and up (7+)"), ("8", "Average and up (8+)"), ("9", "High only (9+)")]


CUSTOM_MAX_DAYS = 366


def custom_range(q):
    """range=custom&from=YYYY-MM-DD&to=YYYY-MM-DD, dates in the display timezone, both days included.
    Returns (since_utc, until_utc, from_date, to_date) or None when the dates are missing or invalid."""
    try:
        d1 = datetime.strptime(q.get("from", ""), "%Y-%m-%d").date()
        d2 = datetime.strptime(q.get("to", "") or q.get("from", ""), "%Y-%m-%d").date()
    except ValueError:
        return None
    today = datetime.now(TZ).date()
    d2 = min(d2, today)
    if d1 > d2:
        d1, d2 = d2, d1
    d1 = max(d1, d2 - timedelta(days=CUSTOM_MAX_DAYS - 1))
    since = datetime(d1.year, d1.month, d1.day, tzinfo=TZ).astimezone(timezone.utc)
    until = datetime(d2.year, d2.month, d2.day, tzinfo=TZ).astimezone(timezone.utc) + timedelta(days=1)
    return since, until, d1, d2


def view_dashboard(q):
    now = datetime.now(timezone.utc)
    cr = custom_range(q) if q.get("range") == "custom" else None
    if cr:
        rng = "custom"
        since, until, d1, d2 = cr
        label = d1.strftime("%d %b %Y") if d1 == d2 else f"{d1.strftime('%d %b %Y')} to {d2.strftime('%d %b %Y')}"
        hours = int((until - since).total_seconds() // 3600)
        span = label
    else:
        rng = q.get("range") if q.get("range") in {r[0] for r in RANGES} else "7d"
        label, hours = next((n, h) for k, n, h in RANGES if k == rng)
        since, until = now - timedelta(hours=hours), None
        span = f"last {label}"
    scope = q.get("scope", "watched")
    # the CVE filters every widget below shares; also passed on to the Vulnerabilities page
    f = {"scope": "watched" if scope == "watched" else "", "rule": q.get("rule", ""), "vendor": q.get("vendor", ""),
         "q": q.get("q", ""), "min": q.get("min", ""), "kev": q.get("kev", ""), "epss": q.get("epss", "")}
    if cr:
        f.update({"pfrom": d1.isoformat(), "pto": d2.isoformat()})
    else:
        f["hours"] = str(hours)
    sql, args, _ = cve_query(f)
    upper = until.isoformat() if until else "9999"
    tsql = TIER_SQL.replace("score", "c.score")
    hourly = hours <= 48
    kev_from = (d1 if cr else since.date()).isoformat()
    kev_to = d2.isoformat() if cr else "9999"
    with db() as c:
        counts = {r[0]: r[1] for r in c.execute(f"SELECT {tsql} t, count(*) {sql} GROUP BY t", args)}
        in_range = sum(counts.values())
        total = c.execute("SELECT count(*) FROM cves").fetchone()[0]
        kev_n = c.execute("SELECT count(*) FROM kev WHERE date_added>=? AND date_added<=?",
                          (kev_from, kev_to)).fetchone()[0]
        sent_n = c.execute("SELECT count(*) FROM alerts WHERE sent_at>=? AND sent_at<?", (since.isoformat(), upper)).fetchone()[0]
        lsince, lnow = since.astimezone(TZ), ((until - timedelta(seconds=1)) if until else now).astimezone(TZ)  # buckets follow the display timezone
        if hourly:
            start = lsince.replace(minute=0, second=0, microsecond=0)
            n = hours + (0 if cr else 1)
            buckets = [(start + timedelta(hours=i)).strftime("%Y-%m-%dT%H") for i in range(n)]
            ticks = [b[11:13] + ":00" for b in buckets]
            fmt = "%Y-%m-%dT%H"
        else:
            start = lsince.date()
            n = (lnow.date() - start).days + 1
            buckets = [(start + timedelta(days=i)).isoformat() for i in range(n)]
            ticks = [b[5:] for b in buckets]
            fmt = "%Y-%m-%d"
        series = {t: [0] * n for t in ("HIGH", "AVERAGE", "WARNING")}
        idx = {b: i for i, b in enumerate(buckets)}
        for pub, t in c.execute(f"SELECT c.published, {tsql} t {sql} AND c.score>=7", args):
            d = to_local(pub)
            bk = d.strftime(fmt) if d else None
            if bk in idx and t in series:
                series[t][idx[bk]] += 1
        recent = c.execute(f"SELECT c.*, (k.cve_id IS NOT NULL) inkev {sql} ORDER BY CASE WHEN c.score>=7 THEN 0 ELSE 1 END, c.published DESC NULLS LAST LIMIT 10", args).fetchall()
        byrule = c.execute(f"SELECT c.rule rule, count(*) n, sum(CASE WHEN c.score>=9 THEN 1 ELSE 0 END) h {sql} AND c.rule IS NOT NULL "
                           f"GROUP BY c.rule ORDER BY n DESC LIMIT 10", args).fetchall()
        kevs = c.execute("SELECT cve_id, date_added, info FROM kev WHERE date_added>=? AND date_added<=? "
                         "ORDER BY date_added DESC, cve_id DESC LIMIT 8", (kev_from, kev_to)).fetchall()
        sent = c.execute("SELECT cve_id, kind, rule, score, sent_at FROM alerts WHERE sent_at>=? AND sent_at<? "
                         "ORDER BY sent_at DESC LIMIT 8", (since.isoformat(), upper)).fetchall()
        rules = [r[0] for r in c.execute("SELECT DISTINCT rule FROM cves WHERE rule IS NOT NULL ORDER BY rule")]
        last_poll = meta(c, "last_poll", "never")

    def opt(name, val, text, cur):
        return f'<option value="{E(val)}" {"selected" if cur == val else ""}>{E(text)}</option>'
    keep = {k: v for k, v in q.items() if k not in ("range", "from", "to") and v}
    range_btns = "".join(f'<a class="btn {"" if k == rng else "ghost"}" href="/{E(qs(keep, range=k))}">{E(n)}</a>' for k, n, _ in RANGES)
    today = datetime.now(TZ).date()
    cf, ct = (d1.isoformat(), d2.isoformat()) if cr else ((today - timedelta(days=6)).isoformat(), today.isoformat())
    hidden_keep = "".join(f'<input type="hidden" name="{E(k)}" value="{E(v)}">' for k, v in keep.items())
    custom_btn = (f'<details class="custom"{" open" if cr else ""}><summary class="btn {"" if cr else "ghost"}">Custom</summary>'
                  f'<form method="get" action="/" class="custompop">{hidden_keep}<input type="hidden" name="range" value="custom">'
                  f'<label>From <input type="date" name="from" value="{cf}" max="{today.isoformat()}" required></label>'
                  f'<label>To <input type="date" name="to" value="{ct}" max="{today.isoformat()}" required></label>'
                  f'<button title="Dates in {TZ_NAME}, up to {CUSTOM_MAX_DAYS} days">Apply</button></form></details>')
    range_keep = "".join(f'<input type="hidden" name="{k}" value="{E(v)}">' for k, v in (("from", cf), ("to", ct)) if cr)
    bar = f"""<form method="get" action="/" class="filters" style="margin-bottom:12px">
<input type="hidden" name="range" value="{E(rng)}">{range_keep}
<select name="scope">{opt('scope', 'watched', 'My watchlist', scope)}{opt('scope', 'all', 'All CVEs', scope)}</select>
<select name="rule"><option value="">Any rule / product</option>{''.join(opt('rule', r, r, q.get('rule', '')) for r in rules)}</select>
<input name="vendor" value="{E(q.get('vendor', ''))}" placeholder="vendor" size="10">
<input name="q" value="{E(q.get('q', ''))}" placeholder="text, e.g. remote code" size="16">
<select name="min">{''.join(opt('min', v, t, q.get('min', '')) for v, t in MIN_TIERS)}</select>
<select name="epss">{opt('epss', '', 'Any EPSS', q.get('epss', ''))}{opt('epss', '1', 'EPSS 1%+', q.get('epss', ''))}{opt('epss', '10', 'EPSS 10%+', q.get('epss', ''))}{opt('epss', '50', 'EPSS 50%+', q.get('epss', ''))}</select>
<label><input type="checkbox" name="kev" value="1" {"checked" if q.get('kev') == '1' else ""}> <span class="sev KEV">KEV only</span></label>
<button>Apply</button><a class="btn ghost" href="/{E(qs({}, range=rng, **({"from": cf, "to": ct} if cr else {})))}">Reset</a></form>
<div class="filters" style="margin-bottom:18px"><span class="muted small" style="margin-right:4px">Time range</span>{range_btns}{custom_btn}
<span class="muted small" style="margin-left:auto">Last poll: {short_time(last_poll)} {TZ_NAME}</span></div>"""

    link = lambda **o: "/cves" + qs({k: v for k, v in f.items() if v}, **o)
    tile = lambda color, label_, val, href, txt="#fff": (
        f'<div class="tile"><div class="ic" style="background:{color};color:{txt}">{label_[:1]}</div><div class="tx">'
        f'<div class="k">{label_}</div><div class="v"><a href="{href}">{val}</a></div></div></div>')
    tiles = (tile(TIER_COLOR["HIGH"], "High", counts.get("HIGH", 0), link(tier="HIGH"))
             + tile(TIER_COLOR["AVERAGE"], "Average", counts.get("AVERAGE", 0), link(tier="AVERAGE"), "#0b0b0b")
             + tile(TIER_COLOR["WARNING"], "Warning", counts.get("WARNING", 0), link(tier="WARNING"), "#0b0b0b")
             + tile("#1b1f3b", "All matching", f"{in_range:,}", link())
             + tile("#7a1f1f", "KEV added", kev_n, "/kev")
             + tile("#4f46e5", "Alerts sent", sent_n, "/activity"))
    mx = max([r["n"] for r in byrule] + [1])
    rules_html = "".join(
        f'<tr><td><a href="{E(link(rule=r["rule"]))}">{E(r["rule"])}</a></td>'
        f'<td style="width:24%;vertical-align:middle"><div class="hbar" style="width:{r["n"] / mx * 100:.0f}%"></div></td>'
        f'<td class=num>{r["n"]}</td><td class="num">{"<span class=\'sev HIGH\'>" + str(r["h"]) + " high</span>" if r["h"] else ""}</td></tr>'
        for r in byrule) or '<tr><td class="muted">No watchlist hits in this range.</td></tr>'
    kev_html = "".join(
        f'<tr><td><a href="/cve/{E(k["cve_id"])}">{E(k["cve_id"])}</a></td>'
        f'<td>{E((json.loads(k["info"] or "{}")).get("vendorProject", ""))} {E((json.loads(k["info"] or "{}")).get("product", ""))}</td>'
        f'<td class="muted num">{E(k["date_added"] or "")}</td></tr>' for k in kevs) or '<tr><td class="muted">None added in this range.</td></tr>'
    sent_html = "".join(
        f'<div class="ev"><div class="small muted">{short_time(a["sent_at"])}</div><a href="/cve/{E(a["cve_id"])}">{E(a["cve_id"])}</a> '
        f'{badge(a["score"])} {"<span class=\'sev KEV\'>KEV</span>" if a["kind"] == "kev" else ""}<div class="small">{E(a["rule"] or "")}</div></div>'
        for a in sent) or '<p class="muted" style="margin:0">No alerts sent in this range.</p>'
    every = 1 if n <= 13 else 2 if n <= 26 else 4 if n <= 50 else 6 if n <= 75 else 10 if n <= 120 else -(-n // 12)
    what = "watchlist" if scope == "watched" else "all CVEs"
    body = f"""{bar}<div class="tiles">{tiles}</div>
<div class="row c2"><div>
{card(f"CVEs scored 7 and above per {'hour' if hourly else 'day'} · {span} · {what}", stacked_bars(buckets, series, ticks, every))}
{card(f"Latest · {span}", f"<table>{CVE_HEAD}{cve_rows(recent)}</table>" if recent else '<p class="muted" style="padding:8px">Nothing in this range.</p>',
      f'<a class="btn ghost" href="{E(link())}">View all {in_range:,}</a>', flush=True)}
</div><div>
{card("Watchlist hits", f"<table>{rules_html}</table>", '<a class="btn ghost" href="/watchlist">Edit</a>', flush=True)}
{card("CISA KEV added", f"<table>{kev_html}</table>", '<a class="btn ghost" href="/kev">All</a>', flush=True)}
{card("Alerts sent", f'<div class="timeline">{sent_html}</div>' if sent else sent_html, '<a class="btn ghost" href="/activity">All</a>')}
</div></div>"""
    return page("Dashboard", body, "/", subtitle=f"- {span}")


def cve_query(q):
    where, args = ["c.state='PUBLISHED'"], []
    if q.get("scope") == "watched":
        where.append("c.rule IS NOT NULL")
    if q.get("rule"):
        where.append("c.rule=?")
        args.append(q["rule"])
    if q.get("q"):
        s = q["q"].strip()
        if s.upper().startswith("CVE-"):
            where.append("c.cve_id LIKE ?")
            args.append(s.upper() + "%")
        else:
            where.append("(c.title LIKE ? OR c.description LIKE ?)")
            args += [f"%{s}%", f"%{s}%"]
    if q.get("vendor") or q.get("product"):
        sub, sargs = [], []
        if q.get("vendor"):
            sub.append("vendor=?")
            sargs.append(vw.norm(q["vendor"]))
        if q.get("product"):
            sub.append("product=?")
            sargs.append(vw.norm(q["product"]))
        where.append(f"c.cve_id IN (SELECT cve_id FROM products WHERE {' AND '.join(sub)})")
        args += sargs
    if q.get("cwe"):
        where.append("c.cwes LIKE ?")
        args.append(f'%"{q["cwe"].upper()}"%')
    tiers = q.get("tier")
    if tiers:
        tiers = tiers if isinstance(tiers, list) else [tiers]
        where.append(f"{TIER_SQL.replace('score', 'c.score')} IN ({','.join('?' * len(tiers))})")
        args += tiers
    for key, col in (("min", "c.score"), ("epss", "c.epss")):
        if q.get(key):
            try:
                v = float(q[key])
                where.append(f"{col}>=?")
                args.append(v / 100 if key == "epss" else v)
            except ValueError:
                pass
    if q.get("scored") == "1":
        where.append("c.score IS NOT NULL")
    if q.get("kev") == "1":
        where.append("k.cve_id IS NOT NULL")
    if q.get("hours"):
        try:
            where.append("c.published>=?")
            args.append((datetime.now(timezone.utc) - timedelta(hours=float(q["hours"]))).isoformat())
        except ValueError:
            pass
    elif q.get("pfrom") or q.get("pto"):
        cr = custom_range({"from": q.get("pfrom") or q.get("pto"), "to": q.get("pto") or q.get("pfrom")})
        if cr:
            where.append("c.published>=? AND c.published<?")
            args += [cr[0].isoformat(), cr[1].isoformat()]
    elif q.get("days") and q["days"] != "all":
        try:
            where.append("c.published>=?")
            args.append((datetime.now(timezone.utc) - timedelta(days=float(q["days"]))).isoformat())
        except ValueError:
            pass
    order = {"score": "c.score DESC NULLS LAST, c.published DESC", "epss": "c.epss DESC NULLS LAST",
             "updated": "c.updated DESC NULLS LAST"}.get(q.get("sort"), "c.published DESC NULLS LAST")
    sql = f"FROM cves c LEFT JOIN kev k USING(cve_id) WHERE {' AND '.join(where)}"
    return sql, args, order


EXAMPLES = [("CVEs in KEV", "kev=1"), ("Watchlist, High", "scope=watched&tier=HIGH"), ("EPSS ≥ 10%", "epss=10&sort=epss"),
            ("Critical PHP", "rule=PHP&min=9"), ("Magento", "rule=Magento+%2F+Adobe+Commerce"), ("Linux kernel", "rule=Linux+kernel&min=7"),
            ("SQL injection (CWE-89)", "cwe=CWE-89&min=7"), ("RCE", "q=remote+code+execution&min=7"),
            ("XSS (CWE-79)", "cwe=CWE-79&min=7"), ("Last 24h, 7+", "days=1&min=7")]


def view_cves(q):
    sql, args, order = cve_query(q)
    pg = max(1, int(q.get("page", "1"))) if str(q.get("page", "1")).isdigit() else 1
    with db() as c:
        n = c.execute(f"SELECT count(*) {sql}", args).fetchone()[0]
        rows = c.execute(f"SELECT c.*, (k.cve_id IS NOT NULL) inkev {sql} ORDER BY {order} LIMIT ? OFFSET ?",
                         args + [PAGE_SIZE, (pg - 1) * PAGE_SIZE]).fetchall()
        rules = [r[0] for r in c.execute("SELECT DISTINCT rule FROM cves WHERE rule IS NOT NULL ORDER BY rule")]

    def opt(name, val, label):
        cur = q.get(name)
        sel = (val in cur) if isinstance(cur, list) else (cur == val)
        return f'<option value="{E(val)}" {"selected" if sel else ""}>{E(label)}</option>'

    tiers = q.get("tier") or []
    tiers = tiers if isinstance(tiers, list) else [tiers]
    tier_boxes = "".join(
        f'<label><input type="checkbox" name="tier" value="{t}" {"checked" if t in tiers else ""}>'
        f'<span class="sev {t}">{TIER_LABEL[t]}</span></label>' for t in ("HIGH", "AVERAGE", "WARNING", "LOW", "UNSCORED"))
    search = f"""<form method="get" action="/cves"><div class="searchbar">
<input name="q" value="{E(q.get('q', ''))}" placeholder="CVE id, or words in the title and description"><button>Search</button></div>
<div class="adv">
<input name="vendor" value="{E(q.get('vendor', ''))}" placeholder="vendor" size="11">
<input name="product" value="{E(q.get('product', ''))}" placeholder="product" size="11">
<input name="cwe" value="{E(q.get('cwe', ''))}" placeholder="CWE-89" size="8">
<select name="scope">{opt('scope', '', 'All CVEs')}{opt('scope', 'watched', 'Watchlist only')}</select>
<select name="rule"><option value="">Any rule</option>{''.join(opt('rule', r, r) for r in rules)}</select>
<select name="days">{opt('days', 'all', 'Any time')}{opt('days', '1', 'Last 24h')}{opt('days', '7', 'Last 7 days')}{opt('days', '30', 'Last 30 days')}{opt('days', '90', 'Last 90 days')}</select>
<select name="sort">{opt('sort', '', 'Newest')}{opt('sort', 'score', 'Highest score')}{opt('sort', 'epss', 'Highest EPSS')}{opt('sort', 'updated', 'Recently updated')}</select>
{tier_boxes}<label><input type="checkbox" name="kev" value="1" {"checked" if q.get('kev') == '1' else ""}><span class="sev KEV">KEV</span></label>
<label><input type="checkbox" name="scored" value="1" {"checked" if q.get('scored') == '1' else ""}>Hide unscored</label>
{f'<input type="hidden" name="hours" value="{E(q["hours"])}"><span class="tag">published in last {E(q["hours"])}h</span>' if q.get("hours") else ""}
{f'<input type="hidden" name="pfrom" value="{E(q.get("pfrom", ""))}"><input type="hidden" name="pto" value="{E(q.get("pto", ""))}"><span class="tag">published {E(q.get("pfrom", ""))} to {E(q.get("pto", ""))} {TZ_NAME}</span>' if (q.get("pfrom") or q.get("pto")) and not q.get("hours") else ""}
<a href="/cves">Reset</a></div></form>"""
    chips = "".join(f'<a class="chip" href="/cves?{h}">{E(n)}</a>' for n, h in EXAMPLES)
    pages = (n + PAGE_SIZE - 1) // PAGE_SIZE
    pager = f'<div class="pager"><span class="muted">Page {pg} of {max(pages, 1)}</span>'
    if pg > 1:
        pager += f'<a class="btn ghost" href="/cves{E(qs(q, page=pg - 1))}">← Previous</a>'
    if pg < pages:
        pager += f'<a class="btn ghost" href="/cves{E(qs(q, page=pg + 1))}">Next →</a>'
    pager += "</div>"
    trs = cve_rows(rows) or '<tr><td colspan=5 class="muted">No CVEs match.</td></tr>'
    body = f"""<div class="row c2">{card("Search", search)}{card("Search examples", chips)}</div>
{card(f'Search results <small class="muted">({n:,} CVEs found)</small>', f"<table>{CVE_HEAD}{trs}</table>{pager}",
      f'<a class="btn ghost" href="/cves.csv{E(qs(q, page=""))}">⤓ Export CSV</a>', flush=True)}"""
    return page("Vulnerabilities", body, "/cves")


def export_csv(q):
    sql, args, order = cve_query(q)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["cve_id", "score", "tier", "kev", "epss", "rule", "published", "updated", "title", "description", "products"])
    with db() as c:
        for r in c.execute(f"SELECT c.*, (k.cve_id IS NOT NULL) inkev {sql} ORDER BY {order} LIMIT 20000", args):
            prods = " ".join(f"{v}:{p}" for v, p in json.loads(r["products"] or "[]"))
            w.writerow([r["cve_id"], r["score"], tier_of(r["score"]), "yes" if r["inkev"] else "", r["epss"], r["rule"] or "",
                        r["published"], r["updated"], r["title"], r["description"], prods])
    return buf.getvalue()


VEC_NAMES = {"AV": ("Attack Vector", {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}),
             "AC": ("Attack Complexity", {"L": "Low", "H": "High"}),
             "AT": ("Attack Requirements", {"N": "None", "P": "Present"}),
             "PR": ("Privileges Required", {"N": "None", "L": "Low", "H": "High"}),
             "UI": ("User Interaction", {"N": "None", "R": "Required", "P": "Passive", "A": "Active"}),
             "S": ("Scope", {"U": "Unchanged", "C": "Changed"}),
             "C": ("Confidentiality", {"N": "None", "L": "Low", "H": "High"}),
             "I": ("Integrity", {"N": "None", "L": "Low", "H": "High"}),
             "A": ("Availability", {"N": "None", "L": "Low", "H": "High"}),
             "VC": ("Confidentiality (system)", {"N": "None", "L": "Low", "H": "High"}),
             "VI": ("Integrity (system)", {"N": "None", "L": "Low", "H": "High"}),
             "VA": ("Availability (system)", {"N": "None", "L": "Low", "H": "High"}),
             "SC": ("Confidentiality (next)", {"N": "None", "L": "Low", "H": "High"}),
             "SI": ("Integrity (next)", {"N": "None", "L": "Low", "H": "High"}),
             "SA": ("Availability (next)", {"N": "None", "L": "Low", "H": "High"})}
# which values make the metric worse (red), the rest show grey
BAD = {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H",
       "VC": "H", "VI": "H", "VA": "H", "SC": "H", "SI": "H", "SA": "H"}


def vector_tiles(vec):
    if not vec:
        return ""
    out = []
    for part in vec.split("/")[1:]:
        k, _, v = part.partition(":")
        if k in VEC_NAMES:
            name, vals = VEC_NAMES[k]
            cls = "HIGH" if BAD.get(k) == v else "NA"
            out.append(f'<div>{E(name)}<span class="sev {cls}">{E(vals.get(v, v))}</span></div>')
    return f'<div class="vec">{"".join(out)}</div>' if out else ""


EPSS_TRIED = {}  # CVE -> time of the last lookup, so a CVE without EPSS data is not asked for on every view


def epss_quick(cid, wait=1.0):
    """EPSS of a CVE that has none stored. The page waits at most `wait` seconds for the public API;
    a slower answer is still saved in the background and shows on the next view."""
    now = time.time()
    if now - EPSS_TRIED.get(cid, 0) < 3600:
        return None
    if len(EPSS_TRIED) > 5000:
        EPSS_TRIED.clear()
    EPSS_TRIED[cid] = now
    got = []

    def work():
        try:
            ep = vw.epss_for([cid]).get(cid)
            if ep:
                got.append(ep)
                with db() as c:
                    c.execute("UPDATE cves SET epss=?, epss_pct=? WHERE cve_id=?", (ep[0], ep[1], cid))
        except Exception as e:
            vw.log(f"EPSS for {cid}: {e}")
    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(wait)
    return got[0] if got else None


def view_cve(cid, token=None):
    with db() as c:
        r = c.execute("SELECT c.*, k.info kinfo FROM cves c LEFT JOIN kev k USING(cve_id) WHERE cve_id=?", (cid,)).fetchone()
        alerts = c.execute("SELECT * FROM alerts WHERE cve_id=? AND sent_at IS NOT NULL ORDER BY sent_at", (cid,)).fetchall()
        k = None if r else c.execute("SELECT info FROM kev WHERE cve_id=?", (cid,)).fetchone()
    if not r:
        try:
            rec = vw.fetch_record(cid)
        except Exception:
            rec = None
        if not rec:
            return None
        p = vw.parse_record(rec)
        r = {"cve_id": p["id"], "state": p["state"], "published": p["published"], "updated": p["updated"], "cna": p["cna"],
             "title": p["title"], "description": p["description"], "score": p["score"], "vector": p["vector"],
             "cwes": json.dumps(p["cwes"]), "products": json.dumps(p["products"]), "refs": json.dumps(p["refs"]),
             "score_src": None, "rule": None, "epss": None, "epss_pct": None, "kinfo": k[0] if k else None}
    if r["epss"] is None:
        ep = epss_quick(cid)
        if ep:
            r = dict(r)
            r["epss"], r["epss_pct"] = ep
    kev = json.loads(r["kinfo"]) if r["kinfo"] else None
    prods = json.loads(r["products"] or "[]")
    refs = json.loads(r["refs"] or "[]")
    cwes = json.loads(r["cwes"] or "[]")
    vec = r["vector"] or ""
    ver = vec.split("/")[0].replace("CVSS:", "CVSS v") if vec.startswith("CVSS:") else "CVSS"
    epss = f'<span class="sev EPSS">{r["epss"]:.4f}</span>' if r["epss"] is not None else '<span class="sev NA">N/A</span>'
    metrics = (f'<div class="metrics"><div class="on">{E(ver)} {badge(r["score"])}{" <span class='muted small'>scored by NVD</span>" if r["score_src"] == "nvd" else ""}</div>'
               f'<div>KEV <span class="sev {"YES" if kev else "NA"}">{"yes" if kev else "no"}</span></div>'
               f'<div>EPSS {epss}'
               f'{" <span class=muted small>top " + str(max(1, round(100 - r["epss_pct"] * 100))) + "%</span>" if r["epss_pct"] is not None else ""}</div></div>'
               f'{vector_tiles(vec) or "<p class=muted style=padding:14px>No CVSS vector published yet.</p>"}')
    kev_card = ""
    if kev:
        kev_card = card('Exploited in the wild <span class="sev KEV">CISA KEV</span>',
                        f'<p style="margin-top:0">{E(kev.get("vulnerabilityName", ""))}</p><dl class="kv">'
                        f'<dt>Added</dt><dd>{E(kev.get("dateAdded", ""))}</dd><dt>Due date</dt><dd>{E(kev.get("dueDate", ""))}</dd>'
                        f'<dt>Ransomware</dt><dd>{E(kev.get("knownRansomwareCampaignUse", ""))}</dd>'
                        f'<dt>Action</dt><dd>{E(kev.get("requiredAction", ""))}</dd></dl>')
    prow = "".join(
        f'<tr><td><a href="/cves?vendor={urllib.parse.quote(v)}">{E(v)}</a></td>'
        f'<td><a href="/cves?vendor={urllib.parse.quote(v)}&product={urllib.parse.quote(p)}">{E(p)}</a></td></tr>' for v, p in prods
    ) or '<tr><td class="muted">The record lists no vendor or product yet.</td></tr>'
    arow = "".join(f'<div class="ev"><div class="small muted">{short_time(a["sent_at"])}</div>'
                   f'{"<span class=\'sev KEV\'>KEV</span>" if a["kind"] == "kev" else "New CVE alert"} · {E(a["rule"] or "")}</div>'
                   for a in alerts) or '<p class="muted" style="margin:0">No alert sent for this CVE.</p>'
    record = (f'<dl class="kv"><dt>Status</dt><dd>{E(r["state"] or "")}</dd><dt>Assigner</dt><dd>{E(r["cna"] or "")}</dd>'
              f'<dt>Published</dt><dd>{short_time(r["published"])}</dd><dt>Updated</dt><dd>{short_time(r["updated"])}</dd>'
              f'<dt>Links</dt><dd><a href="https://www.cve.org/CVERecord?id={E(r["cve_id"])}" target="_blank" rel="noreferrer">cve.org ↗</a> · '
              f'<a href="https://nvd.nist.gov/vuln/detail/{E(r["cve_id"])}" target="_blank" rel="noreferrer">NVD ↗</a></dd></dl>')
    watch = (f'<span class="tag">{E(r["rule"])}</span>' if r["rule"] else '<span class="muted">Not on the watchlist.</span>')
    cwe_tags = " ".join(f'<a class="tag" href="/cves?cwe={E(x)}">{E(x)}</a>' for x in cwes)
    body = f"""<div class="row c2"><div>
{card(E(r['title'] or 'Description'), f'<p style="margin:0;white-space:pre-wrap">{E(r["description"] or "")}</p><p class="small muted" style="margin:12px 0 0">{cwe_tags}</p>')}
<div class="card">{metrics}</div>
{card("Affected", f"<table><tr><th>Vendor</th><th>Product</th></tr>{prow}</table>", flush=True)}
{card("References", '<ul class="refs">' + "".join(f'<li><a href="{E(u)}" rel="noreferrer noopener" target="_blank">{E(u)}</a></li>' for u in refs) + "</ul>")}
</div><div>
{kev_card}
{card("Watchlist", watch)}
{cve_client_card(r["cve_id"], r["rule"], token) if is_admin() and token else ""}
{card("CVE record", record)}
{card("Alerts", f'<div class="timeline">{arow}</div>' if alerts else arow)}
</div></div>"""
    return page(r["cve_id"], body, "/cves", subtitle=("- " + r["title"]) if r["title"] else "")


def view_weaknesses(q):
    days = q.get("days", "30")
    since = (datetime.now(timezone.utc) - timedelta(days=float(days))).isoformat() if days != "all" else ""
    counts, high = {}, {}
    with db() as c:
        for cw, sc in c.execute("SELECT cwes, score FROM cves WHERE state='PUBLISHED' AND published>=? AND cwes!='[]'", (since,)):
            for x in json.loads(cw or "[]"):
                counts[x] = counts.get(x, 0) + 1
                if sc is not None and sc >= 7:
                    high[x] = high.get(x, 0) + 1
    top = sorted(counts.items(), key=lambda kv: -kv[1])[:60]
    mx = max([n for _, n in top] + [1])
    trs = "".join(
        f'<tr><td><a href="/cves?cwe={E(k)}&days={E(days)}">{E(k)}</a></td><td style="width:45%;vertical-align:middle">'
        f'<div class="hbar" style="width:{n / mx * 100:.0f}%"></div></td><td class=num>{n:,}</td>'
        f'<td class=num><a href="/cves?cwe={E(k)}&min=7&days={E(days)}">{high.get(k, 0):,}</a></td>'
        f'<td><a href="https://cwe.mitre.org/data/definitions/{E(k.split("-")[-1])}.html" target="_blank" rel="noreferrer">cwe.mitre.org ↗</a></td></tr>'
        for k, n in top) or '<tr><td class="muted">No data.</td></tr>'
    sel = "".join(f'<a class="btn {"" if days == d else "ghost"}" href="/weaknesses?days={d}">{lab}</a> '
                  for d, lab in (("7", "7 days"), ("30", "30 days"), ("all", "All stored")))
    body = card("Most common weaknesses (CWE)", f"<table><tr><th>CWE</th><th></th><th class=num>CVEs</th>"
                f"<th class=num>Scored 7+</th><th></th></tr>{trs}</table>", sel, flush=True)
    return page("Weaknesses", body, "/weaknesses")


def view_vendors(q, token):
    s = vw.norm(q.get("q", ""))
    vendor = q.get("vendor")
    with db() as c:
        if vendor:
            rows = c.execute("SELECT product, count(*) n FROM products WHERE vendor=? GROUP BY product ORDER BY n DESC LIMIT 300",
                             (vendor,)).fetchall()
        elif s:
            rows = c.execute("SELECT vendor, count(DISTINCT product) np, count(*) n FROM products WHERE vendor LIKE ? OR product LIKE ? "
                             "GROUP BY vendor ORDER BY n DESC LIMIT 200", (f"%{s}%", f"%{s}%")).fetchall()
        else:
            rows = c.execute("SELECT vendor, count(DISTINCT product) np, count(*) n FROM products GROUP BY vendor "
                             "ORDER BY n DESC LIMIT 100").fetchall()
    def watch_btn(v, p="*"):
        return (f'<form method="post" action="/watchlist/add" style="display:inline"><input type="hidden" name="csrf" value="{token}">'
                f'<input type="hidden" name="vendor" value="{E(v)}"><input type="hidden" name="product" value="{E(p)}">'
                f'<button class="ghost">+ Watch</button></form>')
    if vendor:
        trs = "".join(f'<tr><td><a href="/cves?vendor={urllib.parse.quote(vendor)}&product={urllib.parse.quote(r["product"])}">{E(r["product"])}</a></td>'
                      f'<td class=num>{r["n"]}</td><td>{watch_btn(vendor, r["product"])}</td></tr>' for r in rows)
        body = (f'<p class="muted small"><a href="/vendors">Vendors</a> / {E(vendor)}</p><h1>{E(vendor)}</h1>'
                f'<p>{watch_btn(vendor)} <span class="muted">watch every product of this vendor</span></p>'
                f'<div class="card"><table><tr><th>Product</th><th class=num>CVEs stored</th><th></th></tr>{trs}</table></div>')
    else:
        trs = "".join(f'<tr><td><a href="/vendors?vendor={urllib.parse.quote(r["vendor"])}">{E(r["vendor"])}</a></td>'
                      f'<td class=num>{r["np"]}</td><td class=num>{r["n"]}</td><td>{watch_btn(r["vendor"])}</td></tr>' for r in rows)
        body = (f'<h1>Vendors & products</h1><form class="filters"><input name="q" value="{E(q.get("q", ""))}" placeholder="search vendor or product">'
                f'<button>Search</button></form><div class="card"><table><tr><th>Vendor</th><th class=num>Products</th>'
                f'<th class=num>CVEs stored</th><th></th></tr>{trs}</table></div>'
                f'<p class="muted small">Only vendors seen in stored CVE records are listed.</p>')
    return page("Vendors", body, "/vendors")


def rule_form(token, rid="", r=None):
    r = r or {"name": "", "match": [], "keywords": [], "exclude": []}
    match = "\n".join(f'{m.get("vendor", "*")}:{m.get("product", "*")}' for m in r.get("match", []))
    return f"""<form method="post" action="/watchlist/save"><input type="hidden" name="csrf" value="{token}">
<input type="hidden" name="id" value="{E(str(rid))}">
<p><input name="name" value="{E(r.get('name', ''))}" placeholder="Rule name, e.g. Magento" style="width:100%" required></p>
<div class="grid2"><div><label class="small muted">Vendor:product, one per line, * is a wildcard (e.g. <code>adobe:*commerce*</code>)</label>
<textarea name="match" rows="4">{E(match)}</textarea></div>
<div><label class="small muted">Keywords (regex on title and description), one per line</label>
<textarea name="keywords" rows="4">{E(chr(10).join(r.get('keywords', [])))}</textarea></div></div>
<div class="grid2"><div><label class="small muted">Exclude (regex), one per line</label>
<textarea name="exclude" rows="2">{E(chr(10).join(r.get('exclude', [])))}</textarea></div>
<div><label class="small muted">Minimum score for this rule (empty = global {CFG.get('min_cvss', 7)})</label><br>
<input name="min_cvss" value="{E(str(r.get('min_cvss', '')))}" size="5">
<label><input type="checkbox" name="no_unscored" value="1" {"checked" if r.get('alert_unscored') is False else ""}> skip CVEs with no score yet</label></div></div>
<p><button>Save rule</button></p></form>"""


def view_watchlist(q, token, flash=None):
    with db() as c:
        rows = c.execute("SELECT id, body FROM rules ORDER BY pos, id").fetchall()
        hits = {r[0]: r[1] for r in c.execute(
            "SELECT rule, count(*) FROM cves WHERE rule IS NOT NULL AND published>=? AND score>=7 GROUP BY rule",
            ((datetime.now(timezone.utc) - timedelta(days=30)).isoformat(),))}
    edit = q.get("edit")
    trs = ""
    for rid, b in rows:
        r = json.loads(b)
        m = " ".join(f'<span class="chip">{E(x.get("vendor", "*"))}:{E(x.get("product", "*"))}</span>' for x in r.get("match", []))
        k = " ".join(f'<span class="chip">/{E(x)}/</span>' for x in r.get("keywords", []))
        floor = r.get("min_cvss", "")
        trs += (f'<tr><td><b>{E(r["name"])}</b></td><td>{m} {k}</td><td class=num>{E(str(floor))}</td>'
                f'<td class=num><a href="/cves?rule={urllib.parse.quote(r["name"])}&days=30&min=7">{hits.get(r["name"], 0)}</a></td>'
                f'<td style="white-space:nowrap"><a class="btn ghost" href="/watchlist?edit={rid}">Edit</a> '
                f'<form method="post" action="/watchlist/delete" style="display:inline"><input type="hidden" name="csrf" value="{token}">'
                f'<input type="hidden" name="id" value="{rid}"><button class="danger">Delete</button></form></td></tr>')
        if edit == str(rid):
            trs += f'<tr><td colspan=5>{rule_form(token, rid, r)}</td></tr>'
    body = f"""<h1>Watchlist</h1>
<p class="muted">Alerts go out for new CVEs that match a rule and score {CFG.get('min_cvss', 7)} or more
(High 9 to 10, Average 8 to 8.9, Warning 7 to 7.9), and for any watched CVE that CISA adds to KEV. Changes apply from the next poll.</p>
<div class="card"><table><tr><th>Rule</th><th>Matches</th><th class=num>Min score</th><th class=num>Hits 30d</th><th></th></tr>{trs}</table></div>
<div class="card"><h2>Add a rule</h2>{rule_form(token)}</div>"""
    return page("Watchlist", body, "/watchlist", flash=flash)


def view_kev(q):
    with db() as c:
        rows = c.execute("SELECT k.cve_id, k.date_added, k.info, c.rule, c.score FROM kev k LEFT JOIN cves c USING(cve_id) "
                         "ORDER BY k.date_added DESC LIMIT 150").fetchall()
        rules = vw.load_rules(c, CFG)
    trs = ""
    for r in rows:
        info = json.loads(r["info"]) if r["info"] else {}
        watched = r["rule"] or next((x.name for x in rules if x.hits_kev(info.get("vendorProject", ""), info.get("product", ""))), "")
        trs += (f'<tr><td><a href="/cve/{E(r["cve_id"])}">{E(r["cve_id"])}</a></td><td>{E(info.get("vendorProject", ""))}</td>'
                f'<td>{E(info.get("product", ""))}</td><td>{E(info.get("vulnerabilityName", ""))}</td>'
                f'<td>{E(watched) if watched else ""}</td><td class="muted">{E(r["date_added"] or "")}</td>'
                f'<td class="muted">{E(info.get("knownRansomwareCampaignUse", ""))}</td></tr>')
    body = (f'<h1>Exploited in the wild (CISA KEV)</h1><p class="muted">Latest 150 entries of the CISA catalog. '
            f'Rows with a rule name are products on our watchlist.</p><div class="card"><table><tr><th>CVE</th><th>Vendor</th>'
            f'<th>Product</th><th>Name</th><th>Watchlist</th><th>Added</th><th>Ransomware</th></tr>{trs}</table></div>')
    return page("KEV", body, "/kev")


def view_activity(q):
    with db() as c:
        rows = c.execute("SELECT a.*, c.title, (k.cve_id IS NOT NULL) inkev FROM alerts a LEFT JOIN cves c USING(cve_id) "
                         "LEFT JOIN kev k USING(cve_id) WHERE a.sent_at IS NOT NULL ORDER BY a.sent_at DESC LIMIT 300").fetchall()
    trs = "".join(
        f'<tr><td class="muted small">{short_time(r["sent_at"])}</td><td>{"⚠ KEV" if r["kind"] == "kev" else "New CVE"}</td>'
        f'<td><a href="/cve/{E(r["cve_id"])}">{E(r["cve_id"])}</a></td><td>{badge(r["score"])}</td><td>{E(r["rule"] or "")}</td>'
        f'<td class="small">{E(r["title"] or "")}</td></tr>' for r in rows
    ) or '<tr><td colspan=6 class="muted">No alerts sent yet.</td></tr>'
    body = (f'<h1>Alerts sent</h1><div class="card"><table><tr><th>Sent</th><th>Type</th><th>CVE</th><th>Score</th>'
            f'<th>Rule</th><th>Title</th></tr>{trs}</table></div>')
    return page("Alerts sent", body, "/activity")


def view_status(q, token, flash=None, err=False):
    with db() as c:
        info = {k: meta(c, k, "") for k in ("last_poll", "cursor", "last_error", "imported_days", "wa_group_id")}
        pend = c.execute("SELECT count(*) FROM pending").fetchone()[0]
        total = c.execute("SELECT count(*) FROM cves").fetchone()[0]
        kevn = c.execute("SELECT count(*) FROM kev").fetchone()[0]
    wa = wa_cfg()
    sess_html, groups_html = "", ""
    status = None
    if wa.get("base_url"):
        try:
            s = wa_call("GET", f"/api/sessions/{wa.get('session', 'default')}")
            status = (s or {}).get("status")
            me = ((s or {}).get("me") or {}).get("id", "")
        except urllib.error.HTTPError as e:
            status, me = ("NOT CREATED" if e.code == 404 else f"error {e.code}"), ""
        except Exception as e:
            status, me = f"unreachable ({e})", ""
        btn = lambda action, label, cls="": (f'<form method="post" action="/wa/{action}" style="display:inline">'
                                             f'<input type="hidden" name="csrf" value="{token}"><button class="{cls}">{label}</button></form>')
        sess_html = f'<p>Session <b>{E(wa.get("session", "default"))}</b>: <b>{E(str(status))}</b> {E(me)}</p>'
        if status in ("NOT CREATED", "STOPPED", "FAILED"):
            sess_html += btn("start", "Start WhatsApp session")
        if status in ("WORKING", "SCAN_QR_CODE", "STARTING"):
            sess_html += (f'<form method="post" action="/wa/logout" style="display:inline" '
                          f'onsubmit="return confirm(\'Log out WhatsApp? The linked number is removed and alerts stop going to WhatsApp until you scan a new QR code.\')">'
                          f'<input type="hidden" name="csrf" value="{token}"><button class="danger">Log out WhatsApp</button></form> ')
        if status in ("SCAN_QR_CODE", "STARTING"):
            sess_html += btn("stop", "Stop", "ghost")
        if status == "SCAN_QR_CODE":
            sess_html += ('<p>Open WhatsApp on the alert phone → Linked devices → Link a device, and scan this code. '
                          'It refreshes every few seconds, reload the page if it expires.</p>'
                          f'<img src="/wa/qr.png?t={int(time.time())}" width="260" height="260" style="background:#fff;padding:8px;border-radius:8px">')
        sess_html += (f'<form method="post" action="/wa/tier" class="filters" style="margin:12px 0">'
                      f'<input type="hidden" name="csrf" value="{token}"><span>Send to the group:</span>'
                      f'{tier_select(wa.get("min_tier"))}<button class="ghost">Save</button>'
                      f'<span class="muted small">KEV alerts always go out.</span></form>')
        if status == "WORKING" and is_admin():
            try:
                gl = wa_call("GET", f"/api/{wa.get('session', 'default')}/groups")
                if isinstance(gl, dict):
                    gl = list(gl.values())
            except Exception as e:
                gl = []
                groups_html = f'<p class="muted">Could not list groups: {E(str(e))}</p>'
            rows = ""
            for g in gl or []:
                gid = g.get("id")
                if isinstance(gid, dict):
                    gid = gid.get("_serialized")
                name = g.get("subject") or g.get("name") or ""
                cur = " (current)" if gid == info["wa_group_id"] or gid == wa.get("group_id") else ""
                rows += (f'<tr><td>{E(name)}{cur}</td><td class="muted small">{E(str(gid))}</td><td>'
                         f'<form method="post" action="/wa/group" style="display:inline"><input type="hidden" name="csrf" value="{token}">'
                         f'<input type="hidden" name="gid" value="{E(str(gid))}"><button class="ghost">Send alerts here</button></form></td></tr>')
            groups_html += (f'<h2 style="margin-top:16px">Groups this number is in</h2><table>{rows or "<tr><td class=muted>None. Add the alert number to the group first.</td></tr>"}</table>')
            sess_html += " " + btn("test", "Send test alert")
    else:
        sess_html = '<p class="muted">No WhatsApp gateway configured (notify.whatsapp.base_url).</p>'
    if wa.get("base_url") and not is_admin():
        # members see the session state only: no QR code, linked number, groups or controls
        sess_html = (f'<p>Session <b>{E(wa.get("session", "default"))}</b>: <b>{E(str(status))}</b></p>'
                     '<p class="muted small">Only an admin can manage the WhatsApp link.</p>')
        groups_html = ""
    n = CFG.get("notify", {})
    chans = []
    if wa.get("base_url"):
        chans.append(f'WhatsApp group: {E(wa.get("group_id") or "not chosen")}')
    for key, label in (("cliq_webhook_url", "Zoho Cliq"), ("slack_webhook_url", "Slack"), ("webhook_url", "Webhook")):
        if n.get(key) or os.environ.get({"cliq_webhook_url": "VULNWATCH_CLIQ_URL", "slack_webhook_url": "VULNWATCH_SLACK_URL",
                                         "webhook_url": "VULNWATCH_WEBHOOK_URL"}[key]):
            chans.append(f"{label}: configured")
    with db() as c:
        nch = c.execute("SELECT count(*) FROM channels WHERE enabled=1").fetchone()[0]
    if nch:
        chans.append(f'<a href="/channels">{nch} webhook channel(s)</a>')
    if (n.get("email") or {}).get("to"):
        chans.append(f'Email: {E(", ".join(n["email"]["to"]))}')
    body = f"""<h1>Status & WhatsApp</h1>
<div class="grid2"><div class="card"><h2>WhatsApp</h2>{sess_html}{groups_html}</div>
<div class="card"><h2>Poller</h2><table>
<tr><th>Last poll</th><td>{E(info['last_poll'] or 'never')}</td></tr>
<tr><th>Feed position</th><td>{E(info['cursor'])}</td></tr>
<tr><th>Retry queue</th><td>{pend}</td></tr>
<tr><th>CVE records stored</th><td>{total:,}</td></tr>
<tr><th>KEV entries</th><td>{kevn:,}</td></tr>
<tr><th>History imported</th><td>{E(info['imported_days'] or 'no')} days</td></tr>
<tr><th>Last error</th><td class="small">{E(info['last_error'] or 'none')}</td></tr>
<tr><th>Alert channels</th><td>{'<br>'.join(chans) or 'none (alerts only in the log)'}</td></tr>
</table></div></div>"""
    return page("Status", body, "/status", flash=flash, err=err)


def view_users(q, token, flash=None, err=False):
    with db() as c:
        rows = c.execute("SELECT * FROM users ORDER BY role, created_at").fetchall()

    def b(action, email, label, cls="ghost"):
        return (f'<form method="post" action="/users/{action}" style="display:inline"><input type="hidden" name="csrf" value="{token}">'
                f'<input type="hidden" name="email" value="{E(email)}"><button class="{cls}">{label}</button></form>')
    trs = "".join(
        f'<tr><td><b>{E(r["name"] or "")}</b><div class="small muted">{E(r["email"])}</div></td>'
        f'<td><span class="sev {"EPSS" if r["role"] == "admin" else "NA"}">{E(r["role"])}</span></td>'
        f'<td>{"active" if r["active"] else "<span class=muted>disabled</span>"}</td>'
        f'<td class="muted small">{short_time(r["created_at"])}</td><td class="muted small">{short_time(r["last_login"])}</td>'
        f'<td style="white-space:nowrap">' + ("<span class=muted>you</span>" if r["email"] == CUR.email else
                                            b("role", r["email"], "Make member" if r["role"] == "admin" else "Make admin") + " " +
                                            b("toggle", r["email"], "Disable" if r["active"] else "Enable") + " " +
                                            b("delete", r["email"], "Delete", "danger")) + "</td></tr>"
        for r in rows)
    body = card("Users", f"<table><tr><th>User</th><th>Role</th><th>State</th><th>Registered</th><th>Last login</th><th></th></tr>{trs}</table>",
                flush=True) + '<p class="muted small">Anyone who can reach this site can register; new accounts are members (read only). Admins change the watchlist, channels, WhatsApp and users.</p>'
    return page("Users", body, "/users", flash=flash, err=err)


SEND_TIERS = [("WARNING", "All alerts (7+)"), ("AVERAGE", "Average and up (8+)"), ("HIGH", "High only (9+)")]


def tier_select(cur, name="min_tier"):
    return f'<select name="{name}">' + "".join(
        f'<option value="{k}" {"selected" if (cur or "WARNING") == k else ""}>{E(v)}</option>' for k, v in SEND_TIERS) + "</select>"


def mask_url(u):
    p = urllib.parse.urlparse(u)
    tail = p.path[-6:] if len(p.path) > 6 else ""
    return f"{p.scheme}://{p.netloc}/…{tail}"


def view_channels(q, token, flash=None, err=False):
    with db() as c:
        rows = c.execute("SELECT * FROM channels ORDER BY id").fetchall()
    def b(action, cid, label, cls="ghost"):
        return (f'<form method="post" action="/channels/{action}" style="display:inline"><input type="hidden" name="csrf" value="{token}">'
                f'<input type="hidden" name="id" value="{cid}"><button class="{cls}">{label}</button></form>')
    trs = "".join(
        f'<tr><td><b>{E(r["name"])}</b></td><td>{E(vw.CHANNEL_KINDS.get(r["kind"], r["kind"]))}</td>'
        f'<td class="muted small">{E(mask_url(r["url"]))}</td>'
        f'<td><form method="post" action="/channels/tier" style="display:flex;gap:6px"><input type="hidden" name="csrf" value="{token}">'
        f'<input type="hidden" name="id" value="{r["id"]}">{tier_select(r["min_tier"])}<button class="ghost">Save</button></form></td>'
        f'<td>{"on" if r["enabled"] else "<span class=muted>off</span>"}</td>'
        f'<td style="white-space:nowrap">{b("test", r["id"], "Send test")} {b("toggle", r["id"], "Turn off" if r["enabled"] else "Turn on")} '
        f'{b("delete", r["id"], "Delete", "danger")}</td></tr>' for r in rows
    ) or '<tr><td colspan=6 class="muted">No webhooks yet.</td></tr>'
    kinds = "".join(f'<option value="{k}">{E(v)}</option>' for k, v in vw.CHANNEL_KINDS.items())
    tiers = "".join(f'<option value="{k}">{E(v)}</option>' for k, v in SEND_TIERS)
    body = f"""<h1>Alert channels</h1>
<p class="muted">Every channel gets the same alerts as the WhatsApp group, filtered by its minimum tier.
CVEs added to CISA KEV always go to every channel.</p>
<div class="card"><table><tr><th>Name</th><th>Type</th><th>URL</th><th>Sends</th><th>State</th><th></th></tr>{trs}</table></div>
{card("Add a webhook", f'''<form method="post" action="/channels/add" class="filters" style="padding:6px 0">
<input type="hidden" name="csrf" value="{token}">
<select name="kind">{kinds}</select><input name="name" placeholder="Name, e.g. Cliq #security" required size="22">
<input name="url" placeholder="https://... webhook URL" required size="60"><select name="min_tier">{tiers}</select>
<button>Add</button></form>''')}"""
    return page("Channels", body, "/channels", flash=flash, err=err)


LOGIN = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title><link rel="icon" type="image/svg+xml" href="/favicon.svg"><style>{css}{hack}</style></head>
<body class="hackbody"><canvas id="rain" aria-hidden="true"></canvas><div class="login hack"><div class="card">
<div class="hd"><div class="brandblk"><h2>{logo}vulnwatch</h2><div class="tagline">{tagline}</div></div></div>
<div class="bd">{msg}{form}</div></div>
<div class="sig">{sig}</div></div>
<script>{rain}</script></body></html>"""

HACK_CSS = """
body.hackbody{background:#040a1a;overflow-x:hidden;-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale;text-rendering:optimizeLegibility}
#rain{position:fixed;inset:0;width:100vw;height:100vh;display:block;z-index:0;opacity:.9}
.login.hack{position:relative;z-index:1;flex-direction:column;gap:20px;display:flex;align-items:center;justify-content:center;
 background:radial-gradient(ellipse 60% 55% at 50% 45%,rgba(4,10,26,.55) 0,rgba(4,10,26,.15) 60%,rgba(4,10,26,.6) 100%)}
.login.hack .card{width:440px;max-width:92vw;background:rgba(10,20,44,.72);backdrop-filter:blur(18px) saturate(1.3);-webkit-backdrop-filter:blur(18px) saturate(1.3);
 border:1px solid rgba(120,170,255,.28);border-radius:16px;box-shadow:0 0 0 1px rgba(255,255,255,.04) inset,0 24px 80px rgba(0,0,0,.55),0 0 60px rgba(59,130,246,.18);color:#e8f0ff}
.login.hack .hd{justify-content:center;padding:28px 28px 8px;border-bottom:0}
.login.hack .brandblk{text-align:center}
.login.hack h2{font-size:26px;font-weight:650;display:flex;gap:10px;align-items:center;justify-content:center;color:#ffffff;margin:0;letter-spacing:.2px}
.login.hack h2 svg{color:#60a5fa!important;filter:drop-shadow(0 0 8px rgba(96,165,250,.55))}
.login.hack .tagline{margin-top:8px;font:600 11.5px/1.4 Inter,-apple-system,Segoe UI,Roboto,sans-serif;color:#93c5fd;letter-spacing:2.2px;text-transform:uppercase}
.login.hack .tagline span{color:#3b5b99}
.login.hack .bd{padding:18px 28px 28px}
.login.hack .muted{color:#a9bbdc}
.login.hack input{background:rgba(3,9,24,.75);border:1px solid #2a4170;color:#ffffff;border-radius:8px;padding:12px 13px;font-size:15px}
.login.hack input::placeholder{color:#6c82ad}
.login.hack input:focus{outline:3px solid rgba(96,165,250,.3);border-color:#60a5fa}
.login.hack button{background:linear-gradient(180deg,#4f8dfd,#2f6cf0);border:1px solid #3b7bf6;color:#fff;font-weight:650;border-radius:8px;padding:12px 14px;letter-spacing:.2px;box-shadow:0 6px 20px rgba(47,108,240,.35)}
.login.hack button:hover{background:linear-gradient(180deg,#609afd,#3b78f4)}
.login.hack .authtabs{border-color:#2a4170;border-radius:10px}.login.hack .authtabs a{background:rgba(3,9,24,.6);color:#a9bbdc}
.login.hack .authtabs a.on{background:#2f6cf0;color:#fff}
.login.hack .btn-alt{background:transparent;border-color:#60a5fa;color:#93c5fd;border-radius:8px}.login.hack .btn-alt:hover{background:rgba(96,165,250,.1)}
.login.hack a{color:#93c5fd}
.login.hack .flash{background:rgba(30,64,140,.35);border:1px solid #2a4170;color:#dbe7ff}.login.hack .flash.err{background:rgba(120,20,30,.4);border-color:#7a1f2b;color:#ffd0d5}
.login.hack .sig{font:500 12.5px Inter,-apple-system,Segoe UI,Roboto,sans-serif;color:#8fb2ec;letter-spacing:.4px}
.login.hack .sig b{color:#ffffff;font-weight:650}
"""

RAIN_JS = """
(function(){
const cv=document.getElementById('rain'),cx=cv.getContext('2d');
const glyphs='0123456789ABCDEF<>/{}[]$#*+=:.';
const words=[__BRAND__'CHAMAN','VULNWATCH','SECURITY','CVE-2026','KEV','CVSS','PATCH'];
let W,H,fs,cols,drops,speed,stream;
function size(){
 const d=Math.min(window.devicePixelRatio||1,3);W=innerWidth;H=innerHeight;
 cv.width=Math.round(W*d);cv.height=Math.round(H*d);cx.setTransform(d,0,0,d,0,0);
 fs=W<600?14:W>2400?22:17;cols=Math.ceil(W/(fs*1.15));
 drops=Array.from({length:cols},()=>Math.random()*-H/fs);
 speed=Array.from({length:cols},()=>0.10+Math.random()*0.18);
 stream=Array.from({length:cols},()=>null);
 cx.fillStyle='#040a1a';cx.fillRect(0,0,W,H);
}
function nextChar(i){
 if(!stream[i]||!stream[i].length){stream[i]=Math.random()<0.05?words[Math.random()*words.length|0].split(''):null}
 if(stream[i]&&stream[i].length)return [stream[i].shift(),true];
 return [glyphs[Math.random()*glyphs.length|0],false];
}
function frame(){
 cx.fillStyle='rgba(4,10,26,0.045)';cx.fillRect(0,0,W,H);
 cx.font='600 '+fs+'px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace';cx.textBaseline='top';
 for(let i=0;i<cols;i++){
  const prev=Math.floor(drops[i]);drops[i]+=speed[i];if(Math.floor(drops[i])===prev)continue;
  const y=Math.floor(drops[i])*fs;if(y<-fs)continue;
  const [ch,word]=nextChar(i);
  cx.fillStyle=word?'#e6f0ff':(Math.random()<0.05?'#bfdbfe':'#3b82f6');
  cx.globalAlpha=word?0.95:0.75;
  cx.fillText(ch,i*fs*1.15,y);
  if(y>H&&Math.random()>0.97){drops[i]=Math.random()*-20;stream[i]=null}
 }
 cx.globalAlpha=1;
}
size();addEventListener('resize',size);
if(matchMedia('(prefers-reduced-motion: reduce)').matches){for(let k=0;k<120;k++)frame();return}
let last=0;
(function loop(t){requestAnimationFrame(loop);if(document.hidden||t-last<33)return;last=t;frame()})(0);
})();
"""

EMAIL_FORM = """<div class="authtabs"><a class="on" href="/login">Log in</a><a href="/register">Register</a></div>
<p class="muted" style="margin-top:0">Log in with your email. We mail you a 5 digit code.</p>
<form method="post" action="/login"><p><input type="email" name="email" placeholder="you@company.com" value="{email}"
style="width:100%" autofocus required></p><button style="width:100%">Send login code</button></form>
<p class="muted" style="margin:18px 0 0;text-align:center">First time here? Register once, then log in.</p>
<a class="btn-alt" href="/register">Create an account</a>"""

REGISTER_FORM = """<div class="authtabs"><a href="/login">Log in</a><a class="on" href="/register">Register</a></div>
<p class="muted" style="margin-top:0">Create an account. We mail a 5 digit code to confirm the address.</p>
<form method="post" action="/register"><p><input name="name" placeholder="Your name" value="{name}" style="width:100%" required maxlength="80"></p>
<p><input type="email" name="email" placeholder="you@company.com" value="{email}" style="width:100%" required></p>
<button style="width:100%">Register and send code</button></form>
<p class="small muted" style="margin-bottom:0">Already registered? <a href="/login">Log in</a></p>"""

CODE_FORM = """<p class="muted small" style="margin-top:0">A 5 digit code was mailed to <b>{email}</b> if it can log in or register.
It is valid for 10 minutes. Check spam too.</p>
<form method="post" action="/login/verify"><input type="hidden" name="email" value="{email}">
<p><input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{{5}}" maxlength="5" placeholder="5 digit code"
style="width:100%;letter-spacing:6px;font-size:20px;text-align:center" autofocus required></p><button style="width:100%">Continue</button></form>
<p class="small"><a href="/login">Use another email or send a new code</a></p>"""


# ---------------------------------------------------------------- client advisory mails

def rule_names(c):
    out = []
    for (b,) in c.execute("SELECT body FROM rules ORDER BY pos, id"):
        try:
            out.append(json.loads(b)["name"])
        except Exception:
            pass
    return out


def cm_signature():
    return os.environ.get("VULNWATCH_CLIENTMAIL_SIGNATURE", "").replace("\\n", "\n")


def cm_status_tag(s):
    cls = {"draft": "AVERAGE", "sent": "SENT", "dismissed": "NA", "failed": "HIGH"}.get(s, "NA")
    return f'<span class="sev {cls}">{E(s)}</span>'


def view_clients(q, token, flash=None, err=False):
    hid = f'<input type="hidden" name="csrf" value="{token}">'
    with db() as c:
        rules = rule_names(c)
        if q.get("id"):
            cl = c.execute("SELECT * FROM clients WHERE id=?", (q["id"],)).fetchone()
            if not cl:
                return page("Clients", card("Not found", "No such client."), "/clients")
            assets = c.execute("SELECT * FROM assets WHERE client_id=? ORDER BY kind, name", (cl["id"],)).fetchall()
            mails = c.execute("SELECT id, cve_id, status, score, created_at, sent_at FROM client_mails WHERE client_id=? "
                              "ORDER BY created_at DESC LIMIT 20", (cl["id"],)).fetchall()
        else:
            rows = c.execute("SELECT cl.*, (SELECT count(*) FROM assets a WHERE a.client_id=cl.id) na, "
                             "(SELECT count(*) FROM client_mails m WHERE m.client_id=cl.id AND m.status='draft') nd "
                             "FROM clients cl ORDER BY cl.name").fetchall()
    if not q.get("id"):
        trs = "".join(
            f'<tr><td><a href="/clients?id={r["id"]}"><b>{E(r["name"])}</b></a>{"" if r["active"] else " <span class=muted>(paused)</span>"}</td>'
            f'<td class="small">{E(r["to_emails"])}</td><td class="small muted">{E(r["cc_emails"] or "")}</td>'
            f'<td class=num>{r["na"]}</td><td class=num>{("<a href=/clientmails>" + str(r["nd"]) + "</a>") if r["nd"] else "0"}</td></tr>'
            for r in rows) or '<tr><td class="muted" colspan=5>No clients yet. Add one below.</td></tr>'
        add = f"""<form method="post" action="/clients/add">{hid}
<div class="row c2"><div><label class="small muted">Client name</label><input name="name" required maxlength="120" style="width:100%" placeholder="Example Retail Pvt Ltd"></div>
<div><label class="small muted">Notes (internal)</label><input name="notes" maxlength="500" style="width:100%" placeholder="Ticket queue, account manager"></div></div>
<div class="row c2" style="margin-top:10px"><div><label class="small muted">To (one or more addresses, comma or new line)</label><textarea name="to_emails" rows="3" required placeholder="it@client.com, owner@client.com"></textarea></div>
<div><label class="small muted">CC (any number)</label><textarea name="cc_emails" rows="3" placeholder="support@company.com"></textarea></div></div>
<p style="margin:10px 0 0"><button>Add client</button></p></form>"""
        st = "" if clientmail.configured() else ('<div class="flash err">Sending is not set up yet. Put VULNWATCH_CLIENTMAIL_USER, '
                                                 'VULNWATCH_CLIENTMAIL_PASSWORD and VULNWATCH_CLIENTMAIL_FROM in /opt/vulnwatch/.env '
                                                 'and restart web. Drafts are still created.</div>')
        body = (st + card("Clients", f"<table><tr><th>Client</th><th>To</th><th>CC</th><th class=num>Assets</th><th class=num>Drafts</th></tr>{trs}</table>", flush=True)
                + card("Add client", add)
                + '<p class="muted small">Add each server and website of a client with the software it runs. When a HIGH (9+) or KEV alert '
                  'comes for that software, a draft mail for the client appears under Client mails. Nothing is sent until you press Send.</p>')
        return page("Clients", body, "/clients", flash=flash, err=err)

    def chk(name, on):
        return f'<label class="small" style="display:inline-flex;gap:4px;margin:0 10px 6px 0"><input type="checkbox" name="r_{E(name)}" value="1" {"checked" if on else ""}>{E(name)}</label>'
    edit = f"""<form method="post" action="/clients/update">{hid}<input type="hidden" name="id" value="{cl["id"]}">
<div class="row c2"><div><label class="small muted">Client name</label><input name="name" value="{E(cl["name"])}" required maxlength="120" style="width:100%"></div>
<div><label class="small muted">Notes (internal)</label><input name="notes" value="{E(cl["notes"] or "")}" maxlength="500" style="width:100%"></div></div>
<div class="row c2" style="margin-top:10px"><div><label class="small muted">To</label><textarea name="to_emails" rows="3" required>{E(cl["to_emails"])}</textarea></div>
<div><label class="small muted">CC</label><textarea name="cc_emails" rows="3">{E(cl["cc_emails"] or "")}</textarea></div></div>
<p style="margin:10px 0 0"><label class="small"><input type="checkbox" name="active" value="1" {"checked" if cl["active"] else ""}> Make drafts for this client</label></p>
<p style="margin:10px 0 0"><button>Save client</button></p></form>"""
    arows = "".join(
        f'<tr><td><span class="tag">{"website" if a["kind"] == "website" else "server"}</span> <b>{E(a["name"])}</b>'
        f'<div class="small muted">{E(a["detail"] or "")}</div></td>'
        f'<td class="small">{E(", ".join(sorted(clientmail.asset_rules(a))) or "none")}</td>'
        f'<td><form method="post" action="/clients/asset_delete" data-msg="Remove {E(a["name"])}?" onsubmit="return confirm(this.dataset.msg)">{hid}'
        f'<input type="hidden" name="id" value="{a["id"]}"><input type="hidden" name="client_id" value="{cl["id"]}"><button class="danger">Remove</button></form></td></tr>'
        for a in assets) or '<tr><td class="muted" colspan=3>No servers or websites yet.</td></tr>'
    add_asset = f"""<form method="post" action="/clients/asset_add">{hid}<input type="hidden" name="client_id" value="{cl["id"]}">
<div class="filters" style="display:flex;gap:8px;flex-wrap:wrap"><select name="kind"><option value="server">Server</option><option value="website">Website</option></select>
<input name="name" required maxlength="200" placeholder="web1.client.com or https://shop.client.com" size="34">
<input name="detail" maxlength="200" placeholder="IP, OS or note (optional)" size="26"></div>
<p class="small muted" style="margin:10px 0 6px">Software on it (watchlist rules)</p><div>{"".join(chk(n, False) for n in rules)}</div>
<p style="margin:8px 0 0"><button>Add server / website</button></p></form>"""
    mrows = "".join(f'<tr><td><a href="/clientmails?id={m["id"]}">{E(m["cve_id"])}</a></td><td>{badge(m["score"])}</td>'
                    f'<td>{cm_status_tag(m["status"])}</td><td class="small muted">{short_time(m["sent_at"] or m["created_at"])}</td></tr>'
                    for m in mails) or '<tr><td class="muted">No mails for this client yet.</td></tr>'
    delete = (f'<form method="post" action="/clients/delete" data-msg="Delete {E(cl["name"])}, its assets and drafts? Sent mail history is kept." onsubmit="return confirm(this.dataset.msg)">'
              f'{hid}<input type="hidden" name="id" value="{cl["id"]}"><button class="danger">Delete client</button></form>')
    body = f"""<div class="row c2"><div>{card("Client", edit)}{card("Servers and websites", f"<table><tr><th>Asset</th><th>Software</th><th></th></tr>{arows}</table>", flush=True)}
{card("Add server or website", add_asset)}</div><div>{card("Mails", f"<table>{mrows}</table>", '<a class="btn ghost" href="/clientmails">All</a>', flush=True)}{card("Danger zone", delete)}</div></div>"""
    return page(cl["name"], body, "/clients", flash=flash, err=err, subtitle="- client")


def view_clientmails(q, token, flash=None, err=False):
    hid = f'<input type="hidden" name="csrf" value="{token}">'
    ok = clientmail.configured()
    cfg = clientmail.smtp_cfg()
    with db() as c:
        if q.get("id"):
            m = c.execute("SELECT * FROM client_mails WHERE id=?", (q["id"],)).fetchone()
        else:
            st = q.get("status") if q.get("status") in ("draft", "sent", "dismissed", "failed") else "draft"
            rows = c.execute("SELECT * FROM client_mails WHERE status=? ORDER BY created_at DESC LIMIT 200", (st,)).fetchall()
            counts = {r[0]: r[1] for r in c.execute("SELECT status, count(*) FROM client_mails GROUP BY status")}
    if not q.get("id"):
        tabs = "".join(f'<a class="btn {"" if k == st else "ghost"}" href="/clientmails?status={k}">{n} ({counts.get(k, 0)})</a>'
                       for k, n in (("draft", "Drafts"), ("failed", "Failed"), ("sent", "Sent"), ("dismissed", "Dismissed")))
        trs = "".join(
            f'<tr><td><a href="/clientmails?id={r["id"]}"><b>{E(r["subject"])}</b></a>'
            f'<div class="small muted">To {E(r["to_emails"])}{(" · CC " + E(r["cc_emails"])) if r["cc_emails"] else ""}</div></td>'
            f'<td><a href="/clients?id={r["client_id"]}">{E(r["client_name"] or "")}</a></td>'
            f'<td><a href="/cve/{E(r["cve_id"])}">{E(r["cve_id"])}</a></td><td>{badge(r["score"])}</td>'
            f'<td class="small muted">{short_time(r["sent_at"] or r["created_at"])}</td></tr>' for r in rows
        ) or '<tr><td class="muted" colspan=5>Nothing here.</td></tr>'
        warn = "" if ok else '<div class="flash err">Sending is not set up yet (VULNWATCH_CLIENTMAIL_* in .env). You can still review and edit drafts.</div>'
        body = (warn + f'<div class="filters" style="margin-bottom:14px">{tabs}</div>'
                + card("Client mails", f"<table><tr><th>Subject</th><th>Client</th><th>CVE</th><th>CVSS</th><th>When</th></tr>{trs}</table>", flush=True))
        return page("Client mails", body, "/clientmails", flash=flash, err=err)
    if not m:
        return page("Client mails", card("Not found", "No such mail."), "/clientmails")
    sender = (f'{E(cfg["name"])} &lt;{E(cfg["from"])}&gt;' if cfg["name"] else E(cfg["from"])) if ok else '<span class="muted">not configured</span>'
    locked = m["status"] == "sent"
    ro = " readonly" if locked else ""
    form = f"""<form method="post" action="/clientmails/save">{hid}<input type="hidden" name="id" value="{m["id"]}">
<dl class="kv"><dt>From</dt><dd>{sender}</dd><dt>Status</dt><dd>{cm_status_tag(m["status"])}{(" <span class=small>" + E(m["error"]) + "</span>") if m["error"] else ""}</dd>
<dt>Client</dt><dd><a href="/clients?id={m["client_id"]}">{E(m["client_name"] or "")}</a></dd>
<dt>CVE</dt><dd><a href="/cve/{E(m["cve_id"])}">{E(m["cve_id"])}</a> {badge(m["score"])} · {E(m["rule"] or "")}</dd>
{("<dt>Sent</dt><dd>" + short_time(m["sent_at"]) + " " + TZ_NAME + " by " + E(m["sent_by"] or "") + "</dd>") if locked else ""}</dl>
<label class="small muted">To</label><textarea name="to_emails" rows="2"{ro}>{E(m["to_emails"])}</textarea>
<label class="small muted">CC</label><textarea name="cc_emails" rows="2"{ro}>{E(m["cc_emails"] or "")}</textarea>
<label class="small muted">Subject</label><input name="subject" value="{E(m["subject"])}" style="width:100%"{ro} maxlength="300">
<label class="small muted" style="display:block;margin-top:8px">Message</label><textarea name="body" rows="26" style="font-family:inherit;font-size:14px"{ro}>{E(m["body"])}</textarea>
{"" if locked else f'''<div class="filters" style="gap:8px;margin-top:12px"><button formaction="/clientmails/send" {"" if ok else "disabled"}
 onclick="return confirm('Send this mail now to every To and CC address shown?')">Send now</button><button class="ghost">Save draft</button></div>'''}</form>"""
    actions = ""
    if not locked:
        other = (f'<form method="post" action="/clientmails/{"restore" if m["status"] == "dismissed" else "dismiss"}" style="display:inline">{hid}'
                 f'<input type="hidden" name="id" value="{m["id"]}"><button class="ghost">{"Back to drafts" if m["status"] == "dismissed" else "Dismiss"}</button></form>')
        regen = (f'<form method="post" action="/clientmails/regen" style="display:inline" onsubmit="return confirm(\'Rebuild the text from the template? Your edits are lost.\')">{hid}'
                 f'<input type="hidden" name="id" value="{m["id"]}"><button class="ghost">Rebuild text</button></form>')
        actions = f'<div class="filters" style="gap:8px;margin-top:8px">{other}{regen}</div>'
    body = card(E(m["subject"]), form + actions)
    return page("Client mail", body, "/clientmails", flash=flash, err=err, subtitle=f"- {m['cve_id']}")


def cve_client_card(cid, rule, token):
    """Admin box on a CVE page: make a draft for a client by hand (any score)."""
    with db() as c:
        clients = c.execute("SELECT * FROM clients ORDER BY name").fetchall()
        assets = c.execute("SELECT * FROM assets").fetchall()
        done = {r["client_id"]: r for r in c.execute("SELECT id, client_id, status FROM client_mails WHERE cve_id=?", (cid,))}
    if not clients:
        return card("Client mail", '<p class="muted" style="margin:0">No clients yet. <a href="/clients">Add clients</a> to draft advisories.</p>')
    hit = {a["client_id"] for a in assets if rule and rule in clientmail.asset_rules(a)}
    rows = ""
    for cl in sorted(clients, key=lambda x: (x["id"] not in hit, x["name"].lower())):
        d = done.get(cl["id"])
        act = (f'<a href="/clientmails?id={d["id"]}">{cm_status_tag(d["status"])}</a>' if d else
               f'<form method="post" action="/clientmails/draft" style="display:inline"><input type="hidden" name="csrf" value="{token}">'
               f'<input type="hidden" name="cve_id" value="{E(cid)}"><input type="hidden" name="client_id" value="{cl["id"]}">'
               f'<button class="{"" if cl["id"] in hit else "ghost"}">Create draft</button></form>')
        rows += (f'<tr><td>{E(cl["name"])}<div class="small muted">{"runs " + E(rule) if cl["id"] in hit else "no matching asset"}</div></td>'
                 f'<td style="text-align:right">{act}</td></tr>')
    return card("Client mail", f"<table>{rows}</table>", flush=True)


def login_page(msg="", form="email", email="", name=""):
    m = f'<p class="flash{" err" if form == "err" or form == "regerr" else ""}">{E(msg)}</p>' if msg else ""
    if form == "code":
        f = CODE_FORM.format(email=E(email))
    elif form in ("register", "regerr"):
        f = REGISTER_FORM.format(email=E(email), name=E(name))
    else:
        f = EMAIL_FORM.format(email=E(email))
    brand = E(BRAND)
    word = "".join(ch for ch in BRAND.upper() if ch.isascii() and ch.isalnum())  # one rain word, letters and digits only
    return LOGIN.format(css=CSS, hack=HACK_CSS, msg=m, form=f,
                        rain=RAIN_JS.replace("__BRAND__", f"'{word}'," if word else ""),
                        title=f"vulnwatch · {brand} Security" if BRAND else "vulnwatch",
                        tagline=f"{brand} Security <span>//</span> CVE intelligence" if BRAND else "CVE intelligence",
                        sig="Built by <b>Chaman</b>" + (f" · {brand} Security Operations" if BRAND else ""),
                        logo=icon("shield").replace("<svg", '<svg width="28" height="28"'))


def user_row(email):
    with db() as c:
        return c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()


def code_hash(email, code):
    return hmac.new(SECRET, f"otp|{email}|{code}".encode(), hashlib.sha256).hexdigest()


def otp_mail(email, code):
    """Subject, plain text and HTML of the sign-in code mail."""
    when = datetime.now(TZ).strftime("%d %b %Y, %H:%M") + f" {TZ_NAME}"
    host = SITE_URL.split("://")[-1]
    site_txt = f" ({host})" if host else ""
    staff = f"{BRAND} staff" if BRAND else "Our team"
    team = f"{BRAND} Security Team" if BRAND else "Security Team"
    site_html = (f' · <a href="{html.escape(SITE_URL)}" style="color:#4f46e5;text-decoration:none">{html.escape(host)}</a>'
                 if SITE_URL.startswith("https://") or SITE_URL.startswith("http://") else "")
    subject = f"{code} is your vulnwatch verification code"
    text = (f"vulnwatch verification code\n\n"
            f"Use this code to sign in to vulnwatch{site_txt}:\n\n    {code}\n\n"
            f"The code is valid for 10 minutes and works only once.\n"
            f"Requested for {email} on {when}.\n\n"
            f"Do not share this code with anyone. {staff} will never ask for it.\n"
            f"If you did not try to sign in, you can ignore this mail; your account stays safe.\n\n"
            f"{team}\nvulnwatch, vulnerability alerting\n")
    h = html.escape
    digits = "".join(f'<td style="width:44px;height:54px;background:#f3f4fb;border:1px solid #dcdff0;border-radius:8px;'
                      f'font:600 28px/54px Menlo,Consolas,monospace;color:#161a33;text-align:center">{h(d)}</td>'
                      f'<td style="width:8px"></td>' for d in code)
    body = f"""<!DOCTYPE html><html><body style="margin:0;padding:0;background:#eef0f4">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#eef0f4;padding:32px 12px">
<tr><td align="center">
<table role="presentation" width="520" cellpadding="0" cellspacing="0" style="max-width:520px;width:100%;background:#ffffff;border-radius:12px;overflow:hidden;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#191919">
<tr><td style="background:#161a33;padding:20px 28px">
<table role="presentation" cellpadding="0" cellspacing="0"><tr>
<td style="width:30px;height:30px;background:#4f46e5;border-radius:7px;text-align:center;font:700 18px/30px Arial,sans-serif;color:#fff">!</td>
<td style="padding-left:10px;font:600 18px Arial,sans-serif;color:#ffffff">vulnwatch</td></tr></table></td></tr>
<tr><td style="padding:30px 28px 8px">
<h1 style="margin:0 0 10px;font-size:21px;font-weight:600;color:#161a33">Your verification code</h1>
<p style="margin:0 0 22px;font-size:15px;line-height:22px;color:#444">Enter this code on the vulnwatch sign-in page to continue.</p>
<table role="presentation" cellpadding="0" cellspacing="0" style="margin:0 0 22px"><tr>{digits}</tr></table>
<p style="margin:0 0 6px;font-size:14px;line-height:21px;color:#444">The code is valid for <b>10 minutes</b> and works only once.</p>
<p style="margin:0 0 22px;font-size:13px;line-height:20px;color:#777">Requested for {h(email)} on {h(when)}.</p>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td style="background:#fff7e6;border-left:3px solid #f18a59;padding:12px 14px;font-size:13px;line-height:20px;color:#5a4a2a">
Do not share this code with anyone. {h(staff)} will never ask for it. If you did not try to sign in, ignore this mail; your account stays safe.</td></tr></table>
</td></tr>
<tr><td style="padding:22px 28px 26px;border-top:1px solid #eceef3;margin-top:18px;font-size:12px;line-height:18px;color:#888">
{h(team)}<br>vulnwatch, vulnerability alerting{site_html}</td></tr>
</table></td></tr></table></body></html>"""
    return subject, text, body


def send_code(email, code):
    subject, text, body = otp_mail(email, code)
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = formataddr(("vulnwatch Security", SMTP["from"]))
    msg["To"] = email
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain=SMTP["from"].split("@")[-1])
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content(text)
    msg.add_alternative(body, subtype="html")
    if int(SMTP["port"]) == 465:
        srv = smtplib.SMTP_SSL(SMTP["host"], 465, timeout=30, context=ssl.create_default_context())
    else:
        srv = smtplib.SMTP(SMTP["host"], int(SMTP["port"]), timeout=30)
        srv.starttls(context=ssl.create_default_context())
    with srv:
        srv.login(SMTP["user"], SMTP["password"])
        srv.send_message(msg)


# ---------------------------------------------------------------- server

class Server(ThreadingHTTPServer):
    request_queue_size = 128  # the default of 5 drops connections when several requests arrive together


class H(BaseHTTPRequestHandler):
    server_version = "vulnwatch"
    sys_version = ""

    def log_message(self, fmt, *args):
        sys.stderr.write(f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} {self.address_string()} {fmt % args}\n")

    # -- auth
    def session(self):
        """Valid cookie of an active user -> cookie value (and CUR is set), else None."""
        CUR.email, CUR.role = "", ""
        ck = self.headers.get("Cookie", "")
        for part in ck.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "vw" and v.count(".") >= 2:
                em_b64, exp, sig = v.rsplit(".", 2)
                good = hmac.new(SECRET, f"{em_b64}.{exp}".encode(), hashlib.sha256).hexdigest()
                if hmac.compare_digest(sig, good) and exp.isdigit() and int(exp) > time.time():
                    try:
                        email = urllib.parse.unquote(em_b64)
                    except Exception:
                        return None
                    u = user_row(email)
                    if u and u["active"]:
                        CUR.email, CUR.role = u["email"], u["role"]
                        return v
        return None

    def new_cookie(self, email):
        em = urllib.parse.quote(email, safe="@")
        exp = str(int(time.time()) + SESSION_HOURS * 3600)
        sig = hmac.new(SECRET, f"{em}.{exp}".encode(), hashlib.sha256).hexdigest()
        return f"vw={em}.{exp}.{sig}; Path=/; Max-Age={SESSION_HOURS * 3600}; HttpOnly; Secure; SameSite=Strict"

    def cookie(self, name):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return ""

    def device_sig(self, email, exp):
        return hmac.new(SECRET, f"device|{email}|{exp}".encode(), hashlib.sha256).hexdigest()

    def device_cookie(self, email):
        exp = str(int(time.time()) + DEVICE_DAYS * 86400)
        return f"vwd={exp}.{self.device_sig(email, exp)}; Path=/login; Max-Age={DEVICE_DAYS * 86400}; HttpOnly; Secure; SameSite=Strict"

    def known_device(self, email):
        """True when this browser completed a login for this address before, so an attacker cannot lock its owner out."""
        exp, _, sig = self.cookie("vwd").partition(".")
        return exp.isdigit() and int(exp) > time.time() and hmac.compare_digest(sig.encode(), self.device_sig(email, exp).encode())

    def issue_code(self, email, register_name=None):
        """Mail a code bound to this browser. Returns "wait", or None on success (self.otp_cid is the challenge).
        The mail goes out in the background: the mail server takes seconds, and the page should not wait for it."""
        now = time.time()
        self.otp_cid = None
        with OTP_LOCK:
            for k in [k for k, v in OTPS.items() if now >= v["exp"]]:
                del OTPS[k]
            for k in [k for k, t in OTP_SENT.items() if now - t >= OTP_RESEND]:
                del OTP_SENT[k]
            if email in OTP_SENT:
                return "wait"
            code = f"{secrets.randbelow(10 ** OTP_DIGITS):0{OTP_DIGITS}d}"
            cid = secrets.token_urlsafe(24)
            OTPS[cid] = {"email": email, "h": code_hash(email, code), "exp": now + OTP_TTL, "tries": 0,
                         "register": register_name}
            OTP_SENT[email] = now
        kind = "register" if register_name else "login"

        def work():
            for attempt in (1, 2):
                try:
                    send_code(email, code)
                    self.log_message("%s code sent to %s", kind, email)
                    return
                except Exception as e:
                    self.log_message("code mail failed for %s (try %s): %s", email, attempt, e)
                    if attempt == 1:
                        time.sleep(3)
            with OTP_LOCK:  # no mail went out: let the user ask again at once
                OTPS.pop(cid, None)
                OTP_SENT.pop(email, None)
        threading.Thread(target=work, daemon=True).start()
        self.otp_cid = cid
        return None

    def code_page(self, email, cid=None):
        """The "code mailed" page. It always sets a vwc cookie of the same shape, so the answer does not show
        whether a code was really issued. A browser that already holds a live code for this address keeps it."""
        if not cid:
            old = self.cookie("vwc")
            with OTP_LOCK:
                cur = OTPS.get(old)
                cid = old if cur and cur["email"] == email else secrets.token_urlsafe(24)
        return self.send(200, login_page("", "code", email),
                         headers={"Set-Cookie": f"vwc={cid}; Path=/; Max-Age={OTP_TTL}; HttpOnly; Secure; SameSite=Strict"})

    def csrf(self, sess):
        return hmac.new(SECRET, ("csrf" + sess).encode(), hashlib.sha256).hexdigest()[:32]

    def send(self, code, body, ctype="text/html; charset=utf-8", headers=None):
        b = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        if len(b) > 1400 and ctype.startswith("text/"):
            self.send_header("Vary", "Accept-Encoding")
            if "gzip" in (self.headers.get("Accept-Encoding") or ""):
                b = gzip.compress(b, 5)
                self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def redirect(self, to, headers=None):
        self.send_response(303)
        self.send_header("Location", to)
        for k, v in (headers or {}).items():
            for x in v if isinstance(v, list) else [v]:
                self.send_header(k, x)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def query(self):
        u = urllib.parse.urlparse(self.path)
        q = {}
        for k, v in urllib.parse.parse_qs(u.query).items():
            q[k] = v if k == "tier" else v[-1]
        return u.path, q

    def form(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        if n > 200_000:
            return {}
        return {k: v[-1] for k, v in urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8", "replace")).items()}

    # -- GET
    def do_GET(self):
        path, q = self.query()
        if path == "/login":
            return self.send(200, login_page())
        if path == "/register":
            return self.send(200, login_page(form="register"))
        if path == "/healthz":
            return self.send(200, "ok", "text/plain")
        if path in ("/favicon.svg", "/favicon.ico"):
            return self.send(200, FAVICON, "image/svg+xml")
        sess = self.session()
        if not sess:
            return self.redirect("/login")
        if path == "/logout":
            return self.redirect("/login", {"Set-Cookie": "vw=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict"})
        tok = self.csrf(sess)
        try:
            if path == "/":
                return self.send(200, view_dashboard(q))
            if path == "/cves":
                return self.send(200, view_cves(q))
            if path == "/cves.csv":
                return self.send(200, export_csv(q), "text/csv; charset=utf-8",
                                 {"Content-Disposition": 'attachment; filename="vulnwatch-cves.csv"'})
            if path.startswith("/cve/"):
                cid = path[5:].upper()
                if not cid.startswith("CVE-") or len(cid) > 24:
                    return self.send(404, page("Not found", "<h1>Not found</h1>"))
                out = view_cve(cid, tok)
                return self.send(200, out) if out else self.send(404, page("Not found", "<h1>CVE not found</h1>"))
            if path == "/vendors":
                return self.send(200, view_vendors(q, tok))
            if path == "/watchlist":
                return self.send(200, view_watchlist(q, tok, q.get("msg")))
            if path == "/kev":
                return self.send(200, view_kev(q))
            if path == "/activity":
                return self.send(200, view_activity(q))
            if path == "/status":
                return self.send(200, view_status(q, tok, q.get("msg"), q.get("err") == "1"))
            if path == "/channels":
                return self.send(200, view_channels(q, tok, q.get("msg"), q.get("err") == "1"))
            if path == "/weaknesses":
                return self.send(200, view_weaknesses(q))
            if path == "/users":
                if not is_admin():
                    return self.send(403, page("Admins only", card("Admins only", "Only an admin can see the user list.")))
                return self.send(200, view_users(q, tok, q.get("msg"), q.get("err") == "1"))
            if path in ("/clients", "/clientmails"):
                if not is_admin():
                    return self.send(403, page("Admins only", card("Admins only", "Only an admin can see clients and client mails.")))
                fn = view_clients if path == "/clients" else view_clientmails
                return self.send(200, fn(q, tok, q.get("msg"), q.get("err") == "1"))
            if path == "/wa/qr.png":
                if not is_admin():  # the QR links a phone to the alert number
                    return self.send(403, page("Admins only", card("Admins only", "Only an admin can link WhatsApp.")))
                wa = wa_cfg()
                img, ct = wa_call("GET", f"/api/{wa.get('session', 'default')}/auth/qr?format=image", raw=True)
                return self.send(200, img, ct or "image/png")
            return self.send(404, page("Not found", "<h1>Not found</h1>"))
        except Exception as e:
            self.log_message("error on %s: %s", path, e)
            return self.send(500, page("Error", f"<h1>Something failed</h1><p class='muted'>{E(str(e))}</p>"))

    # -- POST
    def do_POST(self):
        path, _ = self.query()
        f = self.form()
        valid = lambda e: 3 < len(e) <= 200 and e.count("@") == 1 and "." in e.split("@")[1] and " " not in e
        if path == "/login":
            email = (f.get("email") or "").strip().lower()[:200]
            u = user_row(email) if valid(email) else None
            self.otp_cid = None
            if u and u["active"]:
                err = self.issue_code(email)
                if err == "wait":  # answered like every other case below; the cooldown is only logged
                    self.log_message("login code asked again within %ss for %s", OTP_RESEND, email)
            else:
                self.log_message("login code asked for unknown or disabled address: %s", email)
            # same answer either way, so the page does not reveal which addresses have accounts
            return self.code_page(email, self.otp_cid)
        if path == "/register":
            email = (f.get("email") or "").strip().lower()[:200]
            name = (f.get("name") or "").strip()[:80]
            if not valid(email) or not name:
                return self.send(400, login_page("Enter your name and a valid email.", "regerr", email, name))
            u = user_row(email)
            if u and not u["active"]:
                return self.code_page(email)
            err = self.issue_code(email, None if u else name)
            if err == "wait":
                self.log_message("register code asked again within %ss for %s", OTP_RESEND, email)
            return self.code_page(email, self.otp_cid)
        if path == "/login/verify":
            email = (f.get("email") or "").strip().lower()[:200]
            code = (f.get("code") or "").strip()
            reg = None
            known = self.known_device(email)
            with OTP_LOCK:
                now = time.time()
                for k in list(OTP_FAILS):
                    OTP_FAILS[k] = [t for t in OTP_FAILS[k] if now - t < 86400]
                    if not OTP_FAILS[k]:
                        del OTP_FAILS[k]
                cid = self.cookie("vwc")
                cur = OTPS.get(cid)
                ok = False
                if not known and len(OTP_FAILS.get(email, ())) >= OTP_MAX_FAILS:
                    # same answer as a wrong code, so the page does not show that the address exists
                    self.log_message("login blocked, %s wrong codes in 24h for %s", OTP_MAX_FAILS, email)
                elif cur and cur["email"] == email and now < cur["exp"] and cur["tries"] < OTP_MAX_TRIES:
                    cur["tries"] += 1
                    ok = hmac.compare_digest(cur["h"], code_hash(email, code))
                    if ok:
                        reg = cur.get("register")
                        OTPS.pop(cid, None)
                    elif not known:
                        OTP_FAILS.setdefault(email, []).append(now)
                elif cur and now >= cur["exp"]:
                    OTPS.pop(cid, None)
            if ok:
                now = datetime.now(timezone.utc).isoformat(timespec="seconds")
                with db() as c:
                    if reg and not c.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
                        c.execute("INSERT INTO users (email, name, role, active, created_at) VALUES (?,?,?,1,?)",
                                  (email, reg, "admin" if email in ADMIN_EMAILS else "member", now))
                        self.log_message("registered %s", email)
                    c.execute("UPDATE users SET last_login=? WHERE email=?", (now, email))
                    c.commit()
                u = user_row(email)
                if not u or not u["active"]:
                    return self.send(401, login_page("This account is disabled.", "err", email))
                self.log_message("login ok for %s", email)
                return self.redirect("/", {"Set-Cookie": [self.new_cookie(email), self.device_cookie(email)]})
            time.sleep(1)
            self.log_message("code wrong or expired for %s", email)
            return self.send(401, login_page("Wrong or expired code.", "err", email))
        sess = self.session()
        if not sess:
            return self.redirect("/login")
        if not hmac.compare_digest(f.get("csrf", ""), self.csrf(sess)):
            return self.send(403, page("Forbidden", card("Form expired", "Go back and reload the page.")))
        if path.split("/")[1] in ("watchlist", "channels", "wa", "users", "clients", "clientmails") and not is_admin():
            return self.send(403, page("Admins only", card("Admins only", "Only an admin can change this. Ask an admin to give you the admin role.")))
        try:
            if path == "/watchlist/save":
                return self.save_rule(f)
            if path == "/watchlist/add":
                v, p = (f.get("vendor") or "").strip(), (f.get("product") or "*").strip() or "*"
                if not v or v == "*":  # never create a catch-all rule from a bare request
                    return self.redirect("/watchlist?" + urllib.parse.urlencode({"msg": "Pick a vendor to watch."}))
                name = v if p == "*" else f"{v} {p}"
                body = {"name": name, "match": [{"vendor": v, "product": p}]}
                with db() as c:
                    dbcompat.lock_cves(c)  # a second click waits here, then finds the rule already saved
                    if same_rule(c, body):
                        return self.redirect("/watchlist?" + urllib.parse.urlencode({"msg": f"Already watching {name}."}))
                    pos = (c.execute("SELECT max(pos) FROM rules").fetchone()[0] or 0) + 1
                    c.execute("INSERT INTO rules (pos, body) VALUES (?,?)", (pos, json.dumps(body)))
                    vw.rematch_changed(vw.load_rules(c, CFG), c, changed=vw.Rule(body))
                    n = watched_count(c)
                return self.redirect("/watchlist?" + urllib.parse.urlencode({"msg": f"Watching {name}. {n} stored CVEs match the watchlist."}))
            if path == "/watchlist/delete":
                with db() as c:
                    dbcompat.lock_cves(c)
                    old = c.execute("SELECT body FROM rules WHERE id=?", (f.get("id"),)).fetchone()
                    if old:
                        c.execute("DELETE FROM rules WHERE id=?", (f.get("id"),))
                        vw.rematch_changed(vw.load_rules(c, CFG), c, old_name=json.loads(old[0])["name"])
                return self.redirect("/watchlist?msg=Rule+deleted")
            if path.startswith("/wa/"):
                return self.wa_action(path[4:], f)
            if path.startswith("/channels/"):
                return self.channel_action(path[10:], f)
            if path.startswith("/clients/"):
                return self.client_action(path[9:], f)
            if path.startswith("/clientmails/"):
                return self.clientmail_action(path[13:], f)
            if path.startswith("/users/"):
                return self.user_action(path[7:], f)
            return self.send(404, page("Not found", "<h1>Not found</h1>"))
        except Exception as e:
            self.log_message("error on %s: %s", path, e)
            return self.send(500, page("Error", f"<h1>Something failed</h1><p class='muted'>{E(str(e))}</p>"))

    def save_rule(self, f):
        name = (f.get("name") or "").strip()
        match = []
        for line in (f.get("match") or "").splitlines():
            line = line.strip()
            if line:
                v, _, p = line.partition(":")
                match.append({"vendor": v.strip() or "*", "product": p.strip() or "*"})
        kws = [x.strip() for x in (f.get("keywords") or "").splitlines() if x.strip()]
        exc = [x.strip() for x in (f.get("exclude") or "").splitlines() if x.strip()]
        import re
        for rx in kws + exc:
            try:
                re.compile(rx)
            except re.error as e:
                return self.redirect("/watchlist?" + urllib.parse.urlencode({"msg": f"Bad regex {rx}: {e}"}))
        if not name or not (match or kws):
            return self.redirect("/watchlist?msg=A+rule+needs+a+name+and+at+least+one+match+or+keyword")
        body = {"name": name, "match": match}
        if kws:
            body["keywords"] = kws
        if exc:
            body["exclude"] = exc
        if (f.get("min_cvss") or "").strip():
            try:
                body["min_cvss"] = float(f["min_cvss"])
            except ValueError:
                pass
        if f.get("no_unscored") == "1":
            body["alert_unscored"] = False
        with db() as c:
            dbcompat.lock_cves(c)
            old = None
            if f.get("id"):
                old = c.execute("SELECT body FROM rules WHERE id=?", (f["id"],)).fetchone()
                if not old:
                    return self.redirect("/watchlist?msg=That+rule+no+longer+exists")
                c.execute("UPDATE rules SET body=? WHERE id=?", (json.dumps(body), f["id"]))
            else:
                if same_rule(c, body):
                    return self.redirect("/watchlist?" + urllib.parse.urlencode({"msg": f"A rule with the same matches as {name} already exists."}))
                pos = (c.execute("SELECT max(pos) FROM rules").fetchone()[0] or 0) + 1
                c.execute("INSERT INTO rules (pos, body) VALUES (?,?)", (pos, json.dumps(body)))
            vw.rematch_changed(vw.load_rules(c, CFG), c, changed=vw.Rule(body), old_name=json.loads(old[0])["name"] if old else None)
            n = watched_count(c)
        return self.redirect("/watchlist?" + urllib.parse.urlencode({"msg": f"Saved {name}. {n} stored CVEs match the watchlist."}))

    def user_action(self, action, f):
        email = (f.get("email") or "").lower()
        back = lambda msg, err=False: self.redirect("/users?" + urllib.parse.urlencode({"msg": msg, **({"err": "1"} if err else {})}))
        if email == CUR.email:
            return back("You cannot change your own account here.", True)
        with db() as c:
            u = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
            if not u:
                return back("No such user", True)
            if action == "role":
                c.execute("UPDATE users SET role=? WHERE email=?", ("member" if u["role"] == "admin" else "admin", email))
            elif action == "toggle":
                c.execute("UPDATE users SET active=? WHERE email=?", (0 if u["active"] else 1, email))
            elif action == "delete":
                c.execute("DELETE FROM users WHERE email=?", (email,))
            else:
                return back("Unknown action", True)
            c.commit()
        return back(f"Updated {email}")

    def channel_action(self, action, f):
        back = lambda msg, err=False: self.redirect("/channels?" + urllib.parse.urlencode({"msg": msg, **({"err": "1"} if err else {})}))
        with db() as c:
            if action == "add":
                url = (f.get("url") or "").strip()
                kind = f.get("kind")
                if kind not in vw.CHANNEL_KINDS or not url.startswith("https://"):
                    return back("Need a type and an https:// URL", True)
                tier_ = f.get("min_tier") if f.get("min_tier") in ("WARNING", "AVERAGE", "HIGH") else "WARNING"
                c.execute("INSERT INTO channels (kind, name, url, min_tier, enabled) VALUES (?,?,?,?,1)",
                          (kind, (f.get("name") or kind).strip()[:80], url, tier_))
                c.commit()
                return back("Channel added. Use Send test to check it.")
            r = c.execute("SELECT * FROM channels WHERE id=?", (f.get("id"),)).fetchone()
            if not r:
                return back("No such channel", True)
            if action == "delete":
                c.execute("DELETE FROM channels WHERE id=?", (r["id"],))
                c.commit()
                return back("Channel deleted")
            if action == "tier":
                t = f.get("min_tier") if f.get("min_tier") in ("WARNING", "AVERAGE", "HIGH") else "WARNING"
                c.execute("UPDATE channels SET min_tier=? WHERE id=?", (t, r["id"]))
                c.commit()
                return back(f"{r['name']} now gets: {dict(SEND_TIERS)[t]}. KEV alerts always go out.")
            if action == "toggle":
                c.execute("UPDATE channels SET enabled=? WHERE id=?", (0 if r["enabled"] else 1, r["id"]))
                c.commit()
                return back("Channel updated")
            if action == "test":
                fake = {"id": "CVE-0000-0000", "title": "vulnwatch test alert", "description": "If you can read this, this channel works.",
                        "score": 9.8, "severity": "CRITICAL", "cwes": [], "refs": [], "products": []}
                try:
                    vw.send_channel(dict(r), [{"kind": "cve", "rule": "test", "why": "test", "cve": fake}])
                except Exception as e:
                    return back(f"Test failed: {e}", True)
                return back(f"Test sent to {r['name']}")
        return self.send(404, page("Not found", "<h1>Not found</h1>"))

    def client_action(self, action, f):
        def back(msg, err=False, cid=None):
            return self.redirect("/clients?" + urllib.parse.urlencode({**({"id": cid} if cid else {}), "msg": msg, **({"err": "1"} if err else {})}))
        with db() as c:
            if action in ("add", "update"):
                name = (f.get("name") or "").strip()[:120]
                to, bad_to = clientmail.parse_emails(f.get("to_emails"))
                cc, bad_cc = clientmail.parse_emails(f.get("cc_emails"))
                cid = f.get("id") if action == "update" else None
                if bad_to or bad_cc:
                    return back("Not an email address: " + ", ".join(bad_to + bad_cc), True, cid)
                if not name or not to:
                    return back("A client needs a name and at least one To address.", True, cid)
                vals = (name, ", ".join(to), ", ".join(cc), (f.get("notes") or "").strip()[:500])
                if action == "add":
                    c.execute("INSERT INTO clients (name, to_emails, cc_emails, notes, active, created_at) VALUES (?,?,?,?,1,?)",
                              vals + (clientmail.now_iso(),))
                    c.commit()
                    cid = c.execute("SELECT max(id) FROM clients").fetchone()[0]
                    return back(f"Added {name}. Now add its servers and websites.", cid=cid)
                c.execute("UPDATE clients SET name=?, to_emails=?, cc_emails=?, notes=?, active=? WHERE id=?",
                          vals + (1 if f.get("active") == "1" else 0, cid))
                c.execute("UPDATE client_mails SET to_emails=?, cc_emails=?, client_name=? WHERE client_id=? AND status='draft'",
                          (vals[1], vals[2], name, cid))
                c.commit()
                return back("Saved. Open drafts now use the new To and CC.", cid=cid)
            if action == "delete":
                cid = f.get("id")
                c.execute("DELETE FROM assets WHERE client_id=?", (cid,))
                c.execute("DELETE FROM client_mails WHERE client_id=? AND status<>'sent'", (cid,))
                c.execute("DELETE FROM clients WHERE id=?", (cid,))
                c.commit()
                return back("Client deleted. Sent mail history is kept.")
            if action == "asset_add":
                cid = f.get("client_id")
                if not c.execute("SELECT 1 FROM clients WHERE id=?", (cid,)).fetchone():
                    return back("No such client", True)
                name = (f.get("name") or "").strip()[:200]
                chosen = [n for n in rule_names(c) if f.get("r_" + n) == "1"]
                if not name:
                    return back("Give the server or website a name.", True, cid)
                if not chosen:
                    return back("Tick at least one software rule for this asset.", True, cid)
                c.execute("INSERT INTO assets (client_id, kind, name, detail, rules, created_at) VALUES (?,?,?,?,?,?)",
                          (cid, "website" if f.get("kind") == "website" else "server", name, (f.get("detail") or "").strip()[:200],
                           json.dumps(chosen), clientmail.now_iso()))
                c.commit()
                return back(f"Added {name}.", cid=cid)
            if action == "asset_delete":
                c.execute("DELETE FROM assets WHERE id=? AND client_id=?", (f.get("id"), f.get("client_id")))
                c.commit()
                return back("Removed.", cid=f.get("client_id"))
        return self.send(404, page("Not found", "<h1>Not found</h1>"))

    def clientmail_action(self, action, f):
        def back(mid, msg, err=False):
            return self.redirect("/clientmails?" + urllib.parse.urlencode({**({"id": mid} if mid else {}), "msg": msg, **({"err": "1"} if err else {})}))
        with db() as c:
            if action == "draft":
                cl = c.execute("SELECT * FROM clients WHERE id=?", (f.get("client_id"),)).fetchone()
                cid = (f.get("cve_id") or "").upper()
                if not cl or not c.execute("SELECT 1 FROM cves WHERE cve_id=?", (cid,)).fetchone():
                    return back(None, "Client or CVE not found (the CVE must be stored in vulnwatch).", True)
                mid = clientmail.create_draft(c, cl, cid, signature=cm_signature())
                return back(mid, "Draft ready. Check it, then press Send now.")
            m = c.execute("SELECT * FROM client_mails WHERE id=?", (f.get("id"),)).fetchone()
            if not m:
                return back(None, "No such mail", True)
            if m["status"] == "sent":
                return back(m["id"], "This mail was already sent.", True)
            if action in ("save", "send") and "body" in f:  # Send also saves what is on screen
                to, bad_to = clientmail.parse_emails(f.get("to_emails"))
                cc, bad_cc = clientmail.parse_emails(f.get("cc_emails"))
                if bad_to or bad_cc or not to:
                    return back(m["id"], "Check the addresses: " + (", ".join(bad_to + bad_cc) or "no To address"), True)
                c.execute("UPDATE client_mails SET to_emails=?, cc_emails=?, subject=?, body=? WHERE id=?",
                          (", ".join(to), ", ".join(cc), (f.get("subject") or m["subject"])[:300], f.get("body") or m["body"], m["id"]))
                c.commit()
                if action == "save":
                    return back(m["id"], "Draft saved.")
                m = c.execute("SELECT * FROM client_mails WHERE id=?", (m["id"],)).fetchone()
            if action in ("dismiss", "restore"):
                c.execute("UPDATE client_mails SET status=? WHERE id=?", ("dismissed" if action == "dismiss" else "draft", m["id"]))
                c.commit()
                return back(None if action == "dismiss" else m["id"], "Dismissed." if action == "dismiss" else "Back in drafts.")
            if action == "regen":
                cl = c.execute("SELECT * FROM clients WHERE id=?", (m["client_id"],)).fetchone()
                if not cl:
                    return back(m["id"], "The client no longer exists.", True)
                clientmail.create_draft(c, cl, m["cve_id"], m["rule"] or None, signature=cm_signature(), force=True)
                return back(m["id"], "Text rebuilt from the template.")
            if action == "send":
                try:
                    to, cc = clientmail.send(m, CUR.email)
                except Exception as e:
                    c.execute("UPDATE client_mails SET status='failed', error=? WHERE id=?", (str(e)[:300], m["id"]))
                    c.commit()
                    self.log_message("client mail %s failed: %s", m["id"], e)
                    return back(m["id"], f"Send failed: {e}", True)
                c.execute("UPDATE client_mails SET status='sent', sent_at=?, sent_by=?, error=NULL WHERE id=?",
                          (clientmail.now_iso(), CUR.email, m["id"]))
                c.commit()
                self.log_message("client mail %s sent by %s to %d To and %d CC", m["id"], CUR.email, len(to), len(cc))
                return back(m["id"], f"Sent to {len(to)} To and {len(cc)} CC addresses.")
        return self.send(404, page("Not found", "<h1>Not found</h1>"))

    def wa_action(self, action, f):
        wa = wa_cfg()
        sess = wa.get("session", "default")
        if action == "start":
            try:
                wa_call("POST", "/api/sessions", {"name": sess, "start": True})
            except urllib.error.HTTPError as e:
                if e.code not in (409, 422):
                    raise
                # the session exists; a FAILED or STOPPED one must be stopped first, else WAHA says "already running"
                try:
                    st = (wa_call("GET", f"/api/sessions/{sess}") or {}).get("status", "")
                except Exception:
                    st = ""
                if st in ("FAILED", "STOPPED", "SCAN_QR_CODE", ""):
                    try:
                        wa_call("POST", f"/api/sessions/{sess}/stop", {})
                    except urllib.error.HTTPError:
                        pass
                    time.sleep(1)
                wa_call("POST", f"/api/sessions/{sess}/start", {})
            time.sleep(3)
            return self.redirect("/status?msg=Session+started,+scan+the+QR+code")
        if action in ("logout", "stop"):
            try:
                wa_call("POST", f"/api/sessions/{sess}/{action}", {})
            except urllib.error.HTTPError as e:
                if action == "logout" and e.code in (400, 404, 422):  # not linked: stopping is enough
                    wa_call("POST", f"/api/sessions/{sess}/stop", {})
                else:
                    raise
            self.log_message("whatsapp session %s by %s", action, CUR.email)
            time.sleep(2)
            return self.redirect("/status?msg=" + urllib.parse.quote(
                "WhatsApp logged out. Alerts go only to the other channels until a new number is linked." if action == "logout"
                else "WhatsApp session stopped."))
        if action == "tier":
            t = f.get("min_tier") if f.get("min_tier") in ("WARNING", "AVERAGE", "HIGH") else "WARNING"
            with db() as c:
                set_meta(c, "wa_min_tier", t)
            return self.redirect("/status?" + urllib.parse.urlencode({"msg": f"WhatsApp group now gets: {dict(SEND_TIERS)[t]}. KEV alerts always go out."}))
        if action == "group":
            gid = f.get("gid", "")
            if not gid.endswith("@g.us"):
                return self.redirect("/status?err=1&msg=That+is+not+a+group+id")
            with db() as c:
                set_meta(c, "wa_group_id", gid)
            return self.redirect("/status?msg=Alerts+will+go+to+this+group+from+the+next+poll")
        if action == "test":
            cfg = json.loads(json.dumps(CFG))
            cfg.setdefault("notify", {})["whatsapp"] = wa
            if not wa.get("group_id"):
                return self.redirect("/status?err=1&msg=Choose+a+group+first")
            vw.send_whatsapp(wa, "🔴 HIGH | CVE-0000-0000 (9.8) [test]\nvulnwatch test alert. If you can read this, WhatsApp alerts work.")
            return self.redirect("/status?msg=Test+alert+sent+to+the+group")
        return self.send(404, page("Not found", "<h1>Not found</h1>"))


def main():
    global CFG, DB_PATH, SECRET, ADMIN_EMAILS, SMTP
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser()
    ap.add_argument("-c", "--config", default=os.environ.get("VULNWATCH_CONFIG", os.path.join(here, "config.json")))
    ap.add_argument("--db", default=os.environ.get("VULNWATCH_DB", os.path.join(here, "vulnwatch.db")))
    ap.add_argument("--listen", default=os.environ.get("VULNWATCH_LISTEN", "127.0.0.1:8090"))
    a = ap.parse_args()
    CFG = vw.load_config(a.config)
    DB_PATH = a.db
    ADMIN_EMAILS = {x.strip().lower() for x in os.environ.get("VULNWATCH_ADMIN_EMAILS", "").split(",") if x.strip()}
    SMTP = {"host": os.environ.get("VULNWATCH_SMTP_HOST", ""), "port": os.environ.get("VULNWATCH_SMTP_PORT", "465"),
            "user": os.environ.get("VULNWATCH_SMTP_USER", ""), "password": os.environ.get("VULNWATCH_SMTP_PASSWORD", ""),
            "from": os.environ.get("VULNWATCH_SMTP_FROM", "")}
    if not ADMIN_EMAILS or not all(SMTP[k] for k in ("host", "user", "password", "from")):
        sys.exit("set VULNWATCH_ADMIN_EMAILS and VULNWATCH_SMTP_HOST/PORT/USER/PASSWORD/FROM")
    st = vw.State(DB_PATH)  # creates tables if the poller has not run yet
    # session key kept in the DB so logins survive a restart
    key = st.get("web_session_key")
    if not key:
        key = secrets.token_hex(32)
        st.set("web_session_key", key)
    SECRET = bytes.fromhex(key)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for a_ in ADMIN_EMAILS:  # admins always exist and keep the admin role
        st.db.execute("INSERT INTO users (email, name, role, active, created_at) VALUES (?,?,'admin',1,?) "
                      "ON CONFLICT(email) DO UPDATE SET role='admin'", (a_, a_.split("@")[0], now))
    st.db.commit()
    vw.load_rules(st.db, CFG)
    st.db.commit()
    st.db.close()  # requests open their own connections; do not leave this one idle in a transaction
    host, _, port = a.listen.rpartition(":")
    srv = Server((host or "0.0.0.0", int(port)), H)
    vw.log(f"dashboard on http://{a.listen}")
    srv.serve_forever()


if __name__ == "__main__":
    main()
