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
    return c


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
    rows = c.execute("SELECT * FROM items WHERE sent_at IS NULL ORDER BY first_seen").fetchall()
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
