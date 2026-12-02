"""Разовая чистка базы от дублей.

Что делает:
  1. находит в очереди записи, чья уязвимость уже была отправлена, и снимает их;
  2. схлопывает записи об одной уязвимости, оставляя самую информативную;
  3. показывает, сколько новостей реально осталось к отправке.

Запуск:
  python -m app.cleanup --dry-run   # только показать
  python -m app.cleanup             # применить
"""
import argparse
import collections
import json
import logging
import sqlite3

from . import dedup
from .store import DB, conn

log = logging.getLogger("cleanup")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    c = conn()
    rows = c.execute("SELECT id, payload, sent_at FROM items").fetchall()
    queued = [(r["id"], json.loads(r["payload"])) for r in rows if not r["sent_at"]]
    sent_ids = {r["id"] for r in rows if r["sent_at"]}
    sent_cves = {str(i).upper() for i in sent_ids if str(i).upper().startswith("CVE-")}

    print(f"всего записей в базе : {len(rows)}")
    print(f"уже отправлено       : {len(sent_ids)}")
    print(f"в очереди            : {len(queued)}")

    # 1. очередь, дублирующая отправленное
    stale = [(i, it) for i, it in queued
             if dedup.cve_key(it).upper() in sent_cves]
    print(f"\n1) в очереди дублируют отправленное: {len(stale)}")
    for i, it in stale[:8]:
        print(f"   {i:<22} {it.get('source','')[:18]:<18} {str(it.get('title'))[:48]}")

    # 2. дубли внутри очереди
    groups = collections.defaultdict(list)
    for i, it in queued:
        groups[dedup.cve_key(it)].append((i, it))
    inner = {k: v for k, v in groups.items() if len(v) > 1}
    extra = sum(len(v) - 1 for v in inner.values())
    print(f"\n2) групп с дублями внутри очереди: {len(inner)} (лишних записей: {extra})")
    for k, v in list(inner.items())[:6]:
        print(f"   {k[:24]:<24} источники: {', '.join(x[1].get('source','?')[:16] for x in v)}")

    print(f"\nОСТАНЕТСЯ К ОТПРАВКЕ: {len(queued) - len(stale) - extra}")

    if args.dry_run:
        print("\n(dry-run: изменения не применены)")
        return

    changed = 0
    for i, _it in stale:
        c.execute("UPDATE items SET sent_at='skip:duplicate' WHERE id=?", (i,))
        changed += 1
    # схлопывание: лишним записям ставим тот же признак, что и снятым
    for k, v in inner.items():
        best = max(v, key=lambda x: dedup._richness(x[1]))
        for i, _it in v:
            if i != best[0]:
                c.execute("UPDATE items SET sent_at='skip:duplicate' WHERE id=?", (i,))
                changed += 1
    c.commit()
    left = c.execute("SELECT COUNT(*) FROM items WHERE sent_at IS NULL").fetchone()[0]
    print(f"\nснято с очереди: {changed}, осталось к отправке: {left}")


if __name__ == "__main__":
    main()
