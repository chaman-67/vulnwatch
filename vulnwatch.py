#!/usr/bin/env python3
"""vulnwatch: alert on new CVEs that hit the products you run.

Data sources (all public, no API key):
  - CVEProject/cvelistV5 deltaLog (official CVE List, refreshed every ~7 min, keeps 30 days)
  - CISA Known Exploited Vulnerabilities catalog (exploited in the wild)
  - FIRST EPSS (probability of exploitation in the next 30 days)

Python 3.9+ standard library only.
"""
import argparse
import concurrent.futures as cf
import fnmatch
import json
import os
import re
import smtplib
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import io
import zipfile
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dbcompat  # noqa: E402
import clientmail  # noqa: E402

DELTA_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"
RECORD_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}xxx/{cve}.json"
CVE_API_URL = "https://cveawg.mitre.org/api/cve/{cve}"  # official CVE Services API, used when GitHub rate limits
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve={ids}"
UA = "vulnwatch/1.0"
KEV_REFRESH_SECONDS = 6 * 3600
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_REFRESH_SECONDS = 24 * 3600
NVD_PAUSE = 7         # seconds between requests; NVD allows 5 per 30 seconds without an API key
NVD_WINDOW = 119      # days; NVD accepts at most 120 per request
DAILY_ZIP_URL = ("https://github.com/CVEProject/cvelistV5/releases/download/"
                 "cve_{d}_at_end_of_day/{d}_delta_CVEs_at_end_of_day.zip")


def log(msg):
    print(f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} {msg}", flush=True)


# ---------------------------------------------------------------- HTTP

def http_get_json(url, timeout=30, retries=3):
    last = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            last = e
            if e.code == 429 and attempt == retries - 1:
                break
        except Exception as e:  # network, timeout, bad JSON
            last = e
        time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"GET {url} failed: {last}")


def http_post_json(url, payload, headers=None, timeout=20):
    data = json.dumps(payload).encode("utf-8")
    h = {"Content-Type": "application/json", "User-Agent": UA}
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=h, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status


# ---------------------------------------------------------------- state

class State:
    def __init__(self, path):
        self.db = dbcompat.connect(path)
        dbcompat.init_schema(self.db)

    def get(self, key, default=None):
        row = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

    def set(self, key, value):
        self.db.execute("INSERT INTO meta (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (key, str(value)))
        self.db.commit()

    def alerted(self, cve_id, kind):
        return self.db.execute(
            "SELECT 1 FROM alerts WHERE cve_id=? AND kind=?", (cve_id, kind)).fetchone() is not None

    def mark(self, cve_id, kind, rule, score):
        self.db.execute("INSERT INTO alerts (cve_id, kind, rule, score, sent_at) VALUES (?,?,?,?,?) "
                        "ON CONFLICT(cve_id, kind) DO UPDATE SET rule=excluded.rule, score=excluded.score, sent_at=excluded.sent_at",
                        (cve_id, kind, rule, score, datetime.now(timezone.utc).isoformat()))
        self.db.commit()

    def pending(self):
        return [r[0] for r in self.db.execute("SELECT cve_id FROM pending WHERE tries < 50")]

    def set_pending(self, failed, done):
        for i in failed:
            self.db.execute("INSERT INTO pending (cve_id, tries) VALUES (?,1) ON CONFLICT(cve_id) DO UPDATE SET tries=pending.tries+1", (i,))
        self.db.executemany("DELETE FROM pending WHERE cve_id=?", [(i,) for i in done])
        self.db.commit()

    def save_cves(self, cves, rules):
        """Store every fetched record (published and rejected) for the dashboard."""
        dbcompat.lock_cves(self.db)
        rules = load_rules(self.db, {}) or rules  # the watchlist may have changed while the records were downloading
        for c in cves:
            r, _ = first_match(rules, c) if c.get("state") == "PUBLISHED" else (None, None)
            self.db.execute(
                """INSERT INTO cves (cve_id,state,published,updated,cna,title,description,score,severity,
                   vector,cwes,products,refs,rule) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(cve_id) DO UPDATE SET state=excluded.state, published=excluded.published,
                   updated=excluded.updated, cna=excluded.cna, title=excluded.title,
                   description=excluded.description,
                   score=CASE WHEN excluded.score IS NULL AND cves.score_src='nvd' THEN cves.score ELSE excluded.score END,
                   severity=CASE WHEN excluded.score IS NULL AND cves.score_src='nvd' THEN cves.severity ELSE excluded.severity END,
                   vector=CASE WHEN excluded.score IS NULL AND cves.score_src='nvd' THEN cves.vector ELSE excluded.vector END,
                   score_src=CASE WHEN excluded.score IS NULL THEN cves.score_src ELSE NULL END,
                   cwes=excluded.cwes, products=excluded.products,
                   refs=excluded.refs, rule=excluded.rule""",
                (c["id"], c.get("state"), c.get("published"), c.get("updated"), c.get("cna"), c["title"],
                 c["description"], c["score"], c["severity"], c.get("vector"), json.dumps(c["cwes"]),
                 json.dumps(c["products"]), json.dumps(c["refs"]), r.name if r else None))
            self.db.execute("DELETE FROM products WHERE cve_id=?", (c["id"],))
            self.db.executemany("INSERT INTO products (vendor, product, cve_id) VALUES (?,?,?) ON CONFLICT DO NOTHING",
                                [(v, p, c["id"]) for v, p in c["products"]])
        self.db.commit()

    def save_nvd(self, scores):
        """scores: {cve_id: (score, severity, vector)}. Fills only CVEs without a score, or scored by NVD before."""
        dbcompat.lock_cves(self.db)
        have = {r[0]: r[1] for r in self.db.execute("SELECT cve_id, score FROM cves WHERE score IS NULL OR score_src='nvd'").fetchall()}
        rows = [(s, sev, vec, i, s) for i, (s, sev, vec) in sorted(scores.items()) if i in have and have[i] != s]
        self.db.executemany("UPDATE cves SET score=?, severity=?, vector=?, score_src='nvd' WHERE cve_id=? "
                            "AND (score IS NULL OR (score_src='nvd' AND score<>?))", rows)
        self.db.commit()
        return len(rows)

    def save_epss(self, ep):
        dbcompat.lock_cves(self.db)
        self.db.executemany("UPDATE cves SET epss=?, epss_pct=? WHERE cve_id=?",
                            [(e, pc, i) for i, (e, pc) in ep.items()])
        self.db.commit()

    def kev_ids(self):
        return {r[0] for r in self.db.execute("SELECT cve_id FROM kev")}

    def add_kev(self, rows):
        self.db.executemany("INSERT INTO kev (cve_id, date_added, info) VALUES (?,?,?) "
                            "ON CONFLICT(cve_id) DO UPDATE SET date_added=excluded.date_added, info=excluded.info", rows)
        self.db.commit()


# ---------------------------------------------------------------- CVE parsing

def norm(s):
    return re.sub(r"\s+", "_", (s or "").strip().lower())


def record_url(cve_id):
    _, year, num = cve_id.split("-")
    return RECORD_URL.format(year=year, bucket=num[:-3] or "0", cve=cve_id)


def parse_cpe(cpe):
    # cpe:2.3:a:vendor:product:version:...
    parts = cpe.split(":")
    if len(parts) > 4 and parts[0] == "cpe":
        return parts[3].replace("\\", ""), parts[4].replace("\\", "")
    return None


def parse_record(rec):
    meta = rec.get("cveMetadata", {})
    cont = rec.get("containers", {})
    cna = cont.get("cna", {})
    adps = cont.get("adp", []) or []
    blocks = [cna] + adps

    products = set()
    for b in blocks:
        for a in b.get("affected", []) or []:
            v, p = a.get("vendor") or "", a.get("product") or ""
            if v or p:
                products.add((norm(v), norm(p)))
            for c in a.get("cpes", []) or []:
                vp = parse_cpe(c)
                if vp:
                    products.add((norm(vp[0]), norm(vp[1])))
        for conf in b.get("configurations", []) or []:
            for node in conf.get("nodes", []) or []:
                for m in node.get("cpeMatch", []) or []:
                    vp = parse_cpe(m.get("criteria", ""))
                    if vp:
                        products.add((norm(vp[0]), norm(vp[1])))

    score, severity, vector = None, None, None
    for b in blocks:
        for m in b.get("metrics", []) or []:
            for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
                c = m.get(key)
                if c and c.get("baseScore") is not None:
                    s = float(c["baseScore"])
                    if score is None or s > score:
                        score, vector = s, c.get("vectorString")
                        severity = c.get("baseSeverity") or sev_from_score(s)

    desc = ""
    for d in cna.get("descriptions", []) or []:
        if d.get("lang", "").startswith("en"):
            desc = d.get("value", "")
            break

    cwes = []
    for pt in cna.get("problemTypes", []) or []:
        for d in pt.get("descriptions", []) or []:
            if d.get("cweId"):
                cwes.append(d["cweId"])

    refs = [r.get("url") for r in cna.get("references", []) or [] if r.get("url")]

    return {
        "id": meta.get("cveId"),
        "state": meta.get("state"),
        "published": meta.get("datePublished"),
        "updated": meta.get("dateUpdated"),
        "cna": meta.get("assignerShortName"),
        "title": cna.get("title") or "",
        "description": desc,
        "products": sorted(products),
        "score": score,
        "severity": (severity or "UNKNOWN").upper(),
        "vector": vector,
        "cwes": sorted(set(cwes)),
        "refs": refs,
    }


def sev_from_score(s):
    if s >= 9.0:
        return "CRITICAL"
    if s >= 7.0:
        return "HIGH"
    if s >= 4.0:
        return "MEDIUM"
    if s > 0:
        return "LOW"
    return "NONE"


# ---------------------------------------------------------------- matching

class Rule:
    def __init__(self, d):
        self.raw = d
        self.name = d["name"]
        self.match = [(norm(m.get("vendor", "*")), norm(m.get("product", "*"))) for m in d.get("match", [])]
        self.keywords = [re.compile(k, re.I) for k in d.get("keywords", [])]
        self.exclude = [re.compile(k, re.I) for k in d.get("exclude", [])]
        self.min_cvss = d.get("min_cvss")
        self.alert_unscored = d.get("alert_unscored")
        self._seen = {}  # (vendor, product) -> bool; the same products repeat across thousands of CVEs

    def _product_hit(self, v, p):
        hit = self._seen.get((v, p))
        if hit is None:
            hit = any(fnmatch.fnmatchcase(v, mv) and fnmatch.fnmatchcase(p, mp) for mv, mp in self.match)
            self._seen[(v, p)] = hit
        return hit

    def hits(self, cve):
        text = f"{cve['title']}\n{cve['description']}" if self.exclude or self.keywords else ""
        if any(x.search(text) for x in self.exclude):
            return None
        for v, p in cve["products"]:
            if self._product_hit(v, p):
                return f"{v}:{p}"
        for k in self.keywords:
            m = k.search(text)
            if m:
                return f'keyword "{m.group(0)}"'
        return None

    def hits_kev(self, vendor, product):
        v, p = norm(vendor), norm(product)
        for mv, mp in self.match:
            if fnmatch.fnmatchcase(v, mv) and fnmatch.fnmatchcase(p, mp):
                return True
        text = f"{vendor} {product}"
        return any(k.search(text) for k in self.keywords)


def first_match(rules, cve):
    for r in rules:
        why = r.hits(cve)
        if why:
            return r, why
    return None, None


def too_old(cfg, cve):
    days = cfg.get("alert_max_age_days", 30)
    if not days or not cve.get("published"):
        return False
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    return cve["published"] < cutoff


def passes_score(cfg, rule, cve):
    floor = rule.min_cvss if rule.min_cvss is not None else cfg.get("min_cvss", 0)
    if cve["score"] is None:
        if rule.alert_unscored is not None:
            return rule.alert_unscored
        return cfg.get("alert_unscored", True)
    return cve["score"] >= floor


# ---------------------------------------------------------------- enrichment

def epss_for(ids):
    out = {}
    ids = list(ids)
    for i in range(0, len(ids), 50):
        try:
            d = http_get_json(EPSS_URL.format(ids=",".join(ids[i:i + 50])), timeout=20, retries=2)
            for row in (d or {}).get("data", []):
                out[row["cve"]] = (float(row["epss"]), float(row["percentile"]))
        except Exception as e:
            log(f"EPSS lookup failed: {e}")
    return out


# ---------------------------------------------------------------- notifiers

# Our own alert tiers (CVSS base score):
#   9.0 - 10.0 -> HIGH, 8.0 - 8.9 -> AVERAGE, 7.0 - 7.9 -> WARNING, below 7 -> no alert
TIERS = [(9.0, "HIGH", "🔴"), (8.0, "AVERAGE", "🟠"), (7.0, "WARNING", "🟡")]
TIER_ORDER = ["UNSCORED", "WARNING", "AVERAGE", "HIGH", "KEV"]


def tier(score):
    if score is None:
        return "UNSCORED", "⚪"
    for floor, name, icon in TIERS:
        if score >= floor:
            return name, icon
    return "BELOW 7", "⚪"


def format_alert(a):
    cve = a["cve"]
    t, icon = tier(cve["score"])
    score = f"{cve['score']:.1f}" if cve["score"] is not None else "no score yet"
    if a["kind"] == "kev":
        head = f"🚨 EXPLOITED IN THE WILD (CISA KEV) | {cve['id']} ({score})"
    else:
        head = f"{icon} {t} | {cve['id']} ({score})"
    lines = [
        f"{head} [{a['rule']}]",
        f"CVSS: {score}" + (f" {cve['vector']}" if cve.get("vector") else "")
        + (f" | EPSS {a['epss'][0]*100:.1f}% (pct {a['epss'][1]*100:.0f})" if a.get("epss") else ""),
        f"Matched: {a['why']}",
    ]
    if a.get("kev"):
        k = a["kev"]
        lines.append(f"KEV: added {k.get('dateAdded')}, due {k.get('dueDate')}, ransomware use: {k.get('knownRansomwareCampaignUse')}")
    if cve["title"]:
        lines.append(f"Title: {cve['title']}")
    desc = cve["description"]
    if len(desc) > 600:
        desc = desc[:600].rsplit(" ", 1)[0] + " ..."
    if desc:
        lines.append(desc)
    if cve["cwes"]:
        lines.append("CWE: " + ", ".join(cve["cwes"]))
    lines.append(f"https://www.cve.org/CVERecord?id={cve['id']}")
    for r in cve["refs"][:3]:
        lines.append(r)
    return "\n".join(lines)


CHANNEL_KINDS = {"cliq": "Zoho Cliq", "slack": "Slack", "discord": "Discord", "teams": "Microsoft Teams", "json": "Generic JSON"}
TIER_RANK = {"UNSCORED": 1, "WARNING": 1, "AVERAGE": 2, "HIGH": 3}


def channel_wants(ch, a):
    if a["kind"] == "kev":
        return True  # exploited in the wild always goes out
    t, _ = tier(a["cve"]["score"])
    return TIER_RANK.get(t, 0) >= TIER_RANK.get(ch.get("min_tier") or "WARNING", 1)


def send_channel(ch, alerts):
    """Send alerts to one webhook channel added from the dashboard."""
    kind, url = ch["kind"], ch["url"]
    if kind == "json":
        http_post_json(url, {"alerts": [
            {"kind": a["kind"], "rule": a["rule"], "matched": a["why"], "tier": tier(a["cve"]["score"])[0],
             "epss": a.get("epss"), "kev": a.get("kev"), "cve": a["cve"], "text": format_alert(a)} for a in alerts]})
        return
    for a in alerts:
        t = format_alert(a)
        if kind == "discord":
            http_post_json(url, {"content": t[:1990]})
        else:  # cliq, slack, teams all take {"text": ...}
            http_post_json(url, {"text": t})
        time.sleep(0.5)


def notify(cfg, alerts, dry_run=False):
    if not alerts:
        return
    texts = [format_alert(a) for a in alerts]
    cap = cfg.get("max_alerts_per_run", 25)
    extra = len(texts) - cap
    if extra > 0:
        ids = ", ".join(a["cve"]["id"] for a in alerts[cap:])
        texts = texts[:cap] + [f"... and {extra} more matched CVEs this run: {ids}"]

    if dry_run:
        for t in texts:
            print("-" * 70)
            print(t)
        print("-" * 70)
        return

    n = cfg.get("notify", {})
    sent_any = False
    errors = []

    cliq = os.environ.get("VULNWATCH_CLIQ_URL") or n.get("cliq_webhook_url")
    if cliq:
        for t in texts:
            try:
                http_post_json(cliq, {"text": t})
                sent_any = True
            except Exception as e:
                errors.append(f"cliq: {e}")

    slack = os.environ.get("VULNWATCH_SLACK_URL") or n.get("slack_webhook_url")
    if slack:
        for t in texts:
            try:
                http_post_json(slack, {"text": t})
                sent_any = True
            except Exception as e:
                errors.append(f"slack: {e}")

    wa = n.get("whatsapp") or {}
    if wa.get("base_url") and wa.get("group_id"):
        mine = [a for a in alerts if channel_wants(wa, a)]
        wa_texts = [format_alert(a) for a in mine[:cap]]
        if len(mine) > cap:
            wa_texts.append(f"... and {len(mine) - cap} more matched CVEs this run: " + ", ".join(a["cve"]["id"] for a in mine[cap:]))
        for t in wa_texts:
            try:
                send_whatsapp(wa, t)
                sent_any = True
            except Exception as e:
                errors.append(f"whatsapp: {e}")
            time.sleep(wa.get("delay_seconds", 3))  # pace messages, a burst looks like spam to WhatsApp

    chans = [c for c in n.get("channels", []) if c.get("enabled")]
    for ch in chans:
        mine = [a for a in alerts if channel_wants(ch, a)]
        if not mine:
            continue
        try:
            send_channel(ch, mine[:cap])
            sent_any = True
        except Exception as e:
            errors.append(f"channel {ch.get('name')}: {e}")

    hook = os.environ.get("VULNWATCH_WEBHOOK_URL") or n.get("webhook_url")
    if hook:
        try:
            http_post_json(hook, {"alerts": [
                {"kind": a["kind"], "rule": a["rule"], "matched": a["why"], "epss": a.get("epss"),
                 "kev": a.get("kev"), "cve": a["cve"], "text": format_alert(a)} for a in alerts]})
            sent_any = True
        except Exception as e:
            errors.append(f"webhook: {e}")

    em = n.get("email")
    if em and em.get("to"):
        try:
            send_email(em, alerts, texts)
            sent_any = True
        except Exception as e:
            errors.append(f"email: {e}")

    if not (cliq or slack or hook or chans or (em and em.get("to")) or (wa.get("base_url") and wa.get("group_id"))):
        for t in texts:
            print("-" * 70)
            print(t)
        sent_any = True

    for e in errors:
        log(f"notify error: {e}")
    if not sent_any and not errors:
        # nothing was tried: every alert is below the tier of every channel. That is not a failure,
        # and raising here would stop the cursor and repeat the same poll forever.
        log(f"{len(alerts)} alert(s) below the tier of every channel, nothing sent")
        return
    if not sent_any:
        raise RuntimeError("every notifier failed, alerts not marked as sent")


def send_whatsapp(wa, text):
    """Send to a WhatsApp group through a self-hosted gateway (WAHA or Evolution API)."""
    base = wa["base_url"].rstrip("/")
    key = os.environ.get("VULNWATCH_WA_API_KEY") or wa.get("api_key", "")
    gid = wa["group_id"]
    if not gid.endswith("@g.us"):
        gid += "@g.us"
    if wa.get("provider", "waha") == "evolution":
        http_post_json(f"{base}/message/sendText/{wa.get('instance', 'vulnwatch')}",
                       {"number": gid, "text": text}, headers={"apikey": key} if key else None)
    else:
        http_post_json(f"{base}/api/sendText",
                       {"session": wa.get("session", "default"), "chatId": gid, "text": text},
                       headers={"X-Api-Key": key} if key else None)


def send_email(em, alerts, texts):
    worst = "KEV" if any(a["kind"] == "kev" for a in alerts) else max(
        (tier(a["cve"]["score"])[0] for a in alerts),
        key=lambda s: TIER_ORDER.index(s) if s in TIER_ORDER else 0)
    msg = EmailMessage()
    msg["Subject"] = f"[vulnwatch] {len(alerts)} CVE alert(s), worst: {worst}"
    msg["From"] = em.get("from", em.get("username", "vulnwatch@localhost"))
    msg["To"] = ", ".join(em["to"]) if isinstance(em["to"], list) else em["to"]
    msg.set_content("\n\n".join(texts))
    password = os.environ.get("VULNWATCH_SMTP_PASSWORD") or em.get("password")
    port = int(em.get("port", 587))
    if port == 465:
        s = smtplib.SMTP_SSL(em["host"], port, timeout=30, context=ssl.create_default_context())
    else:
        s = smtplib.SMTP(em["host"], port, timeout=30)
        if em.get("starttls", True):
            s.starttls(context=ssl.create_default_context())
    with s:
        if em.get("username"):
            s.login(em["username"], password)
        s.send_message(msg)


# ---------------------------------------------------------------- jobs

def fetch_record(cve_id):
    try:
        return http_get_json(record_url(cve_id), retries=2)
    except Exception:
        return http_get_json(CVE_API_URL.format(cve=cve_id), retries=3)


def fetch_records(ids, workers=4):
    """Returns (parsed records, ids that failed). Failed ids are retried on the next run."""
    out, failed = {}, []
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(fetch_record, i): i for i in ids}
        for f in cf.as_completed(futs):
            i = futs[f]
            try:
                rec = f.result()
                if rec:
                    out[i] = parse_record(rec)
            except Exception as e:
                failed.append(i)
                log(f"fetch failed, will retry next run: {i}: {e}")
    return out, failed


def changed_since(delta, since):
    ids = {}
    for batch in delta:
        if batch.get("fetchTime", "") <= since:
            continue
        for key in ("new", "updated"):
            for item in batch.get(key, []) or []:
                ids[item["cveId"]] = batch["fetchTime"]
    return ids


def run_cves(cfg, rules, state, dry_run=False, since=None):
    delta = http_get_json(DELTA_URL, timeout=60)
    newest = max((b.get("fetchTime", "") for b in delta), default="")
    cursor = since or state.get("cursor")
    if cursor is None:
        state.set("cursor", newest)
        log(f"first run: cursor set to {newest}, alerts start from the next poll (use 'backfill' to look back)")
        return []

    ids = changed_since(delta, cursor)
    oldest = min((b.get("fetchTime", "") for b in delta), default="")
    if cursor < oldest:
        log(f"WARNING: cursor {cursor} is older than the 30 day delta window ({oldest}), some changes were missed")
    log(f"{len(ids)} CVE records changed since {cursor}")

    retry = [] if dry_run else state.pending()
    if retry:
        log(f"retrying {len(retry)} records that failed earlier")
    todo = sorted(set(ids) | set(retry))
    recs, failed = fetch_records(todo)
    if not dry_run:
        state.set_pending(failed, [i for i in todo if i not in failed])
    elif failed:
        log(f"{len(failed)} records could not be fetched in this dry run")
    if not dry_run:
        state.save_cves(recs.values(), rules)
    kev = state.kev_ids()
    alerts = []
    for cid, cve in recs.items():
        if cve["state"] != "PUBLISHED":
            continue
        rule, why = first_match(rules, cve)
        if not rule or not passes_score(cfg, rule, cve):
            continue
        if too_old(cfg, cve):
            continue  # an old CVE whose record was just edited (vendors bulk-update hundreds); KEV still alerts
        if not dry_run and state.alerted(cid, "cve"):
            continue
        alerts.append({"kind": "cve", "rule": rule.name, "why": why, "cve": cve,
                       "in_kev": cid in kev})

    alerts.sort(key=lambda a: -(a["cve"]["score"] or 0))
    if alerts:
        ep = epss_for(a["cve"]["id"] for a in alerts)
        for a in alerts:
            a["epss"] = ep.get(a["cve"]["id"])
        if not dry_run:
            state.save_epss(ep)

    notify(cfg, alerts, dry_run=dry_run)
    if not dry_run:
        for a in alerts:
            state.mark(a["cve"]["id"], "cve", a["rule"], a["cve"]["score"])
        if newest and not since:
            state.set("cursor", newest)
        state.set("last_poll", datetime.now(timezone.utc).isoformat(timespec="seconds"))
    return alerts


def import_history(rules, state, days):
    """Load past CVE records for the dashboard from the daily end-of-day zips. Sends no alerts."""
    today = datetime.now(timezone.utc).date()
    total = 0
    for n in range(days, 0, -1):
        d = (today - timedelta(days=n)).isoformat()
        url = DAILY_ZIP_URL.format(d=d)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=120) as r:
                blob = r.read()
        except Exception as e:
            log(f"import {d}: download failed: {e}")
            continue
        recs = []
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            for name in z.namelist():
                if name.endswith(".json"):
                    try:
                        recs.append(parse_record(json.loads(z.read(name))))
                    except Exception:
                        pass
        state.save_cves(recs, rules)
        total += len(recs)
        log(f"import {d}: {len(recs)} records")
    # today so far, from the delta log (records the poller has not stored yet)
    delta = http_get_json(DELTA_URL, timeout=60)
    since = today.isoformat() + "T00:00:00"
    have = {r[0] for r in state.db.execute("SELECT cve_id FROM cves WHERE updated >= ?", (since,))}
    ids = [i for i in changed_since(delta, since) if i not in have]
    recs, failed = fetch_records(ids)
    state.save_cves(recs.values(), rules)
    total += len(recs)
    log(f"import today: {len(recs)} records ({len(failed)} failed)")
    state.set("imported_days", days)
    return total


def _match_rows(rules, rows):
    """rows of (cve_id, title, description, products, stored rule) -> [(new rule or None, cve_id)] for those that differ."""
    changes = []
    for cid, title, desc, prods, old in rows:
        c = {"title": title or "", "description": desc or "", "products": [tuple(x) for x in json.loads(prods or "[]")]}
        r, _ = first_match(rules, c)
        new = r.name if r else None
        if new != old:
            changes.append((new, cid))
    return changes


def rematch_changed(rules, db, changed=None, old_name=None):
    """Update stored matches after one rule was added, edited or deleted, looking only at CVEs it can affect:
    those stored under its old name and those its new version hits. rules: the whole watchlist after the change.
    Runs inside the caller's transaction (call lock_cves before touching the rules) and does not commit."""
    ids = set()
    if old_name is not None:
        ids.update(r[0] for r in db.execute("SELECT cve_id FROM cves WHERE rule=?", (old_name,)))
    if changed is not None:
        for v, p in db.execute("SELECT DISTINCT vendor, product FROM products").fetchall():
            if changed._product_hit(v, p):
                ids.update(r[0] for r in db.execute("SELECT cve_id FROM products WHERE vendor=? AND product=?", (v, p)))
        if changed.keywords:
            for cid, title, desc in db.execute("SELECT cve_id, title, description FROM cves WHERE state='PUBLISHED'"):
                text = f"{title or ''}\n{desc or ''}"
                if any(k.search(text) for k in changed.keywords):
                    ids.add(cid)
    ids, changes = sorted(ids), []
    for i in range(0, len(ids), 500):
        part = ids[i:i + 500]
        changes += _match_rows(rules, db.execute(
            "SELECT cve_id, title, description, products, rule FROM cves WHERE state='PUBLISHED' "
            f"AND cve_id IN ({','.join('?' * len(part))})", part).fetchall())
    db.executemany("UPDATE cves SET rule=? WHERE cve_id=?", changes)


def rematch_all(rules, db):
    """Recompute the matched rule of every stored CVE (after the watchlist changes). Writes only rows that change."""
    dbcompat.lock_cves(db)
    rows = db.execute("SELECT cve_id, title, description, products, rule FROM cves WHERE state='PUBLISHED'").fetchall()
    changes = _match_rows(rules, rows)
    db.executemany("UPDATE cves SET rule=? WHERE cve_id=?", changes)
    db.commit()
    return db.execute("SELECT count(*) FROM cves WHERE rule IS NOT NULL").fetchone()[0]


def nvd_score(cve):
    """(score, severity, vector) of an NVD record, or None. Highest CVSS v3/v4 score; v2 only when there is nothing newer."""
    metrics = cve.get("metrics") or {}
    for keys in (("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"), ("cvssMetricV2",)):
        found = [m["cvssData"] for k in keys for m in metrics.get(k) or [] if (m.get("cvssData") or {}).get("baseScore") is not None]
        if found:
            d = max(found, key=lambda x: float(x["baseScore"]))
            s = float(d["baseScore"])
            return s, (d.get("baseSeverity") or sev_from_score(s)).upper(), d.get("vectorString")
    return None


def nvd_fetch(params):
    """All scored CVEs of one NVD query, page by page: {cve_id: (score, severity, vector)}."""
    out, start = {}, 0
    while True:
        d = http_get_json(f"{NVD_URL}?{urllib.parse.urlencode({**params, 'startIndex': start})}", timeout=90)
        if d is None:  # NVD answers a bad request with 404
            raise RuntimeError(f"NVD rejected the query {params}")
        vulns = d.get("vulnerabilities", [])
        for v in vulns:
            s = nvd_score(v["cve"])
            if s:
                out[v["cve"]["id"]] = s
        start += len(vulns)
        time.sleep(NVD_PAUSE)
        if not vulns or start >= d.get("totalResults", 0):
            return out


def _nvd_time(d):
    return d.strftime("%Y-%m-%dT%H:%M:%S.000")


def run_nvd(state):
    """Once a day: take the scores NVD added since the last run. Sends no alerts."""
    now = datetime.now(timezone.utc)
    if time.time() - float(state.get("nvd_tried", "0")) < 3600:  # NVD is often down; try again after an hour
        return 0
    last = state.get("nvd_until")
    since = datetime.fromisoformat(last) if last else now - timedelta(days=2)
    if last and (now - since).total_seconds() < NVD_REFRESH_SECONDS:
        return 0
    state.set("nvd_tried", time.time())  # commits, so no transaction stays open during the download
    since = max(since - timedelta(hours=1), now - timedelta(days=NVD_WINDOW))
    n = state.save_nvd(nvd_fetch({"lastModStartDate": _nvd_time(since), "lastModEndDate": _nvd_time(now), "resultsPerPage": 2000}))
    state.set("nvd_until", now.isoformat())
    log(f"NVD: {n} scores added or changed")
    return n


def nvd_backfill(state):
    """Look up every stored CVE that has no score, by publish date. Sends no alerts."""
    now, total = datetime.now(timezone.utc), 0
    todo = sorted((r[1][:10], r[0]) for r in state.db.execute(
        "SELECT cve_id, published FROM cves WHERE state='PUBLISHED' AND score IS NULL AND published IS NOT NULL").fetchall())
    state.db.commit()
    log(f"NVD: {len(todo)} stored CVEs have no score")
    while todo:
        start = datetime.fromisoformat(todo[0][0]).replace(tzinfo=timezone.utc)
        end = min(start + timedelta(days=NVD_WINDOW), now)
        part = [i for d, i in todo if d <= end.date().isoformat()]
        todo = todo[len(part):]
        if len(part) <= 5:
            got = {}
            for i in part:
                got.update(nvd_fetch({"cveId": i}))
        else:
            got = nvd_fetch({"pubStartDate": _nvd_time(start), "pubEndDate": _nvd_time(end), "resultsPerPage": 2000})
        n = state.save_nvd({i: got[i] for i in part if i in got})
        total += n
        log(f"NVD: published {start.date()} to {end.date()}: {n} of {len(part)} scored")
    state.set("nvd_until", now.isoformat())
    return total


def run_kev(cfg, rules, state, dry_run=False, force=False):
    last = float(state.get("kev_fetched", "0"))
    if not force and time.time() - last < KEV_REFRESH_SECONDS:
        return []
    data = http_get_json(KEV_URL, timeout=60)
    vulns = data.get("vulnerabilities", [])
    known = state.kev_ids()
    first_time = not known
    new = [v for v in vulns if v["cveID"] not in known]
    log(f"KEV catalog: {len(vulns)} entries, {len(new)} new")

    alerts = []
    if not first_time:
        for v in new:
            rule = next((r for r in rules if r.hits_kev(v.get("vendorProject", ""), v.get("product", ""))), None)
            if not rule and not state.alerted(v["cveID"], "cve"):
                continue
            try:
                rec = fetch_record(v["cveID"])
            except Exception:
                rec = None
            cve = parse_record(rec) if rec else {
                "id": v["cveID"], "title": v.get("vulnerabilityName", ""), "description": v.get("shortDescription", ""),
                "score": None, "severity": "UNKNOWN", "cwes": v.get("cwes", []), "refs": [], "products": []}
            if not rule:
                rule, _ = first_match(rules, cve)
            alerts.append({"kind": "kev", "rule": rule.name if rule else "previously alerted",
                           "why": f"{v.get('vendorProject')} {v.get('product')}", "cve": cve, "kev": v})
        if alerts:
            ep = epss_for(a["cve"]["id"] for a in alerts)
            for a in alerts:
                a["epss"] = ep.get(a["cve"]["id"])
        alerts = [a for a in alerts if dry_run or not state.alerted(a["cve"]["id"], "kev")]
        notify(cfg, alerts, dry_run=dry_run)
    else:
        log("first KEV load: catalog stored, no alerts for existing entries")

    if not dry_run:
        for a in alerts:
            state.mark(a["cve"]["id"], "kev", a["rule"], a["cve"].get("score"))
        state.add_kev([(v["cveID"], v.get("dateAdded"), json.dumps(v)) for v in vulns])
        state.set("kev_fetched", time.time())
    return alerts


# ---------------------------------------------------------------- CLI

def load_config(path):
    with open(path) as f:
        return json.load(f)


def effective_cfg(cfg, db):
    """config.json plus settings saved from the dashboard (WhatsApp group)."""
    c = json.loads(json.dumps(cfg))
    row = db.execute("SELECT value FROM meta WHERE key='wa_group_id'").fetchone()
    if row and row[0]:
        c.setdefault("notify", {}).setdefault("whatsapp", {})["group_id"] = row[0]
    row = db.execute("SELECT value FROM meta WHERE key='wa_min_tier'").fetchone()
    if row and row[0]:
        c.setdefault("notify", {}).setdefault("whatsapp", {})["min_tier"] = row[0]
    c.setdefault("notify", {})["channels"] = [
        {"id": r[0], "kind": r[1], "name": r[2], "url": r[3], "min_tier": r[4], "enabled": r[5]}
        for r in db.execute("SELECT id, kind, name, url, min_tier, enabled FROM channels")]
    return c


def load_rules(db, cfg):
    """Watchlist lives in the DB (edited from the dashboard). First start seeds it from config.json."""
    rows = db.execute("SELECT body FROM rules ORDER BY pos, id").fetchall()
    if not rows and cfg.get("watch"):
        db.executemany("INSERT INTO rules (pos, body) VALUES (?,?)",
                       [(i, json.dumps(r)) for i, r in enumerate(cfg["watch"])])
        db.commit()
        rows = db.execute("SELECT body FROM rules ORDER BY pos, id").fetchall()
    return [Rule(json.loads(b)) for (b,) in rows]


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description="Alert on new CVEs for the products you watch.")
    ap.add_argument("-c", "--config", default=os.environ.get("VULNWATCH_CONFIG", os.path.join(here, "config.json")))
    ap.add_argument("--db", default=os.environ.get("VULNWATCH_DB", os.path.join(here, "vulnwatch.db")))
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("poll", help="check once for new CVEs and KEV entries, send alerts")
    lp = sub.add_parser("loop", help="poll forever (for Docker)")
    lp.add_argument("--interval", type=int, default=600, help="seconds between polls (default 600)")
    bf = sub.add_parser("backfill", help="show what would have alerted in the last N days (no alerts sent, no state change)")
    bf.add_argument("--days", type=float, default=3)
    bf.add_argument("--send", action="store_true", help="actually send these alerts and mark them sent")
    ck = sub.add_parser("check", help="fetch one CVE and show whether a rule matches")
    ck.add_argument("cve_id")
    sub.add_parser("test-alert", help="send a test message through every configured notifier")
    sub.add_parser("wa-groups", help="list WhatsApp groups of the linked number, to find group_id")
    im = sub.add_parser("import", help="load the last N days of CVE records into the dashboard (sends no alerts)")
    im.add_argument("--days", type=int, default=30)
    sub.add_parser("nvd", help="look up every stored CVE without a score in NVD (sends no alerts)")
    args = ap.parse_args()

    cfg = load_config(args.config)
    state = State(args.db)
    rules = load_rules(state.db, cfg)
    if not rules:
        sys.exit("watchlist is empty: add rules in the dashboard or in config.json 'watch'")

    if args.cmd == "check":
        rec = http_get_json(record_url(args.cve_id.upper()))
        if not rec:
            sys.exit("not found")
        cve = parse_record(rec)
        rule, why = first_match(rules, cve)
        print(json.dumps({k: cve[k] for k in ("id", "state", "score", "severity", "products", "title")}, indent=1))
        print(f"match: {rule.name + ' / ' + why if rule else 'none'}"
              + (f", passes score filter: {passes_score(cfg, rule, cve)}" if rule else ""))
        return

    if args.cmd == "wa-groups":
        wa = cfg.get("notify", {}).get("whatsapp") or {}
        base = wa.get("base_url", "").rstrip("/")
        key = os.environ.get("VULNWATCH_WA_API_KEY") or wa.get("api_key", "")
        if not base:
            sys.exit("set notify.whatsapp.base_url first")
        if wa.get("provider", "waha") == "evolution":
            url, hdr = f"{base}/group/fetchAllGroups/{wa.get('instance', 'vulnwatch')}?getParticipants=false", {"apikey": key}
        else:
            url, hdr = f"{base}/api/{wa.get('session', 'default')}/groups", {"X-Api-Key": key}
        req = urllib.request.Request(url, headers={"User-Agent": UA, **({k: v for k, v in hdr.items() if v})})
        with urllib.request.urlopen(req, timeout=30) as r:
            groups = json.loads(r.read().decode())
        if isinstance(groups, dict):
            groups = list(groups.values())
        for g in groups:
            gid = g.get("id")
            if isinstance(gid, dict):
                gid = gid.get("_serialized")
            print(f"{gid}\t{g.get('subject') or g.get('name') or ''}")
        return

    cfg = effective_cfg(cfg, state.db)

    if args.cmd == "test-alert":
        fake = {"id": "CVE-0000-0000", "title": "vulnwatch test alert", "description": "If you can read this, alerts work.",
                "score": 9.8, "severity": "CRITICAL", "cwes": [], "refs": [], "products": []}
        notify(cfg, [{"kind": "cve", "rule": "test", "why": "test", "cve": fake}])
        log("test alert sent")
        return

    if args.cmd == "import":
        n = import_history(rules, state, args.days)
        log(f"import done: {n} records stored")
        return

    if args.cmd == "nvd":
        log(f"NVD: {nvd_backfill(state)} scores filled in")
        return

    if args.cmd == "backfill":
        since = (datetime.now(timezone.utc) - timedelta(days=args.days)).strftime("%Y-%m-%dT%H:%M:%S")
        alerts = run_cves(cfg, rules, state, dry_run=not args.send, since=since)
        log(f"backfill: {len(alerts)} matching CVEs in the last {args.days} days")
        return

    def once():
        current = load_rules(state.db, cfg) or rules  # pick up watchlist edits from the dashboard
        ecfg = effective_cfg(cfg, state.db)
        try:
            run_kev(ecfg, current, state)
        except Exception as e:
            log(f"KEV job failed: {e}")
            state.db.rollback()
        try:
            run_cves(ecfg, current, state)
        except Exception as e:
            state.db.rollback()
            state.set("last_error", f"{datetime.now(timezone.utc).isoformat(timespec='seconds')} {e}")
            raise
        try:  # client advisory drafts for new HIGH and KEV alerts; never sends anything
            n = clientmail.make_drafts(state.db, os.environ.get("VULNWATCH_CLIENTMAIL_SIGNATURE", "").replace("\\n", "\n"))
            if n:
                log(f"{n} client mail drafts created")
        except Exception as e:
            log(f"client drafts failed: {e}")
            state.db.rollback()
        try:
            run_nvd(state)
        except Exception as e:
            log(f"NVD job failed, next try in an hour: {e}")
            state.db.rollback()

    if args.cmd == "poll":
        once()
    elif args.cmd == "loop":
        while True:
            try:
                once()
                state.db.commit()  # end the read transaction, PostgreSQL must not sit "idle in transaction"
            except Exception as e:
                log(f"poll failed: {e}")
                try:
                    state.db.rollback()
                except Exception:
                    pass
            time.sleep(args.interval)


if __name__ == "__main__":
    main()
