"""Локальная база: какие уязвимости уже видели и отправили."""
import datetime as dt
import json
import pathlib
import sqlite3

from .config import ROOT

DB = ROOT / "data" / "digest.db"


def _now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def conn():
    DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    c.execute(
        "CREATE TABLE IF NOT EXISTS items("
        " id TEXT PRIMARY KEY, first_seen TEXT, sent_at TEXT,"
        " kev INTEGER DEFAULT 0, cvss REAL DEFAULT 0, payload TEXT)"
    )
    # Учёт по каналам: если новость ушла в Telegram, но не ушла в eXpress,
    # повторная отправка не должна дублировать её в Telegram.
    c.execute(
        "CREATE TABLE IF NOT EXISTS sent_channels("
        " item_id TEXT, channel TEXT, sent_at TEXT, message_id TEXT,"
        " PRIMARY KEY(item_id, channel))"
    )
    return c


def sent_channels_for(c, item_id):
    """В какие каналы новость уже ушла."""
    return {r["channel"] for r in
            c.execute("SELECT channel FROM sent_channels WHERE item_id=?", (item_id,))}


def mark_channel(c, item_id, channel, message_id=None):
    c.execute(
        "INSERT OR REPLACE INTO sent_channels(item_id, channel, sent_at, message_id)"
        " VALUES(?,?,?,?)",
        (item_id, channel, _now(), str(message_id) if message_id else None),
    )
    c.commit()


def known_cves(c):
    """CVE, которые уже отправлены — чтобы не публиковать их повторно."""
    out = set()
    for r in c.execute("SELECT id FROM items WHERE sent_at IS NOT NULL"):
        if str(r["id"]).upper().startswith("CVE-"):
            out.add(str(r["id"]).upper())
    return out


def upsert(c, items):
    for it in items:
        c.execute(
            "INSERT INTO items(id, first_seen, sent_at, kev, cvss, payload) VALUES(?,?,?,?,?,?)"
            " ON CONFLICT(id) DO UPDATE SET"
            "  kev=MAX(items.kev, excluded.kev),"
            "  cvss=MAX(items.cvss, excluded.cvss),"
            "  payload=CASE WHEN items.sent_at IS NULL THEN excluded.payload ELSE items.payload END",
            (it["id"], _now(), None, int(bool(it.get("kev"))), it.get("cvss") or 0,
             json.dumps(it, ensure_ascii=False)),
        )
    c.commit()


def pending(c, urgent_only, urgent_cvss, limit):
    # Сначала самое важное: эксплуатируемые и высокие по CVSS,
    # иначе свежая критичная уязвимость ждёт в очереди за старыми.
    rows = c.execute(
        "SELECT * FROM items WHERE sent_at IS NULL"
        " ORDER BY kev DESC, cvss DESC, first_seen DESC"
    ).fetchall()
    out = []
    for r in rows:
        if urgent_only and not (r["kev"] or (r["cvss"] or 0) >= urgent_cvss):
            continue
        out.append(json.loads(r["payload"]))
        if len(out) >= limit:
            break
    return out


def mark_sent(c, item_id):
    c.execute("UPDATE items SET sent_at=? WHERE id=?", (_now(), item_id))
    c.commit()
