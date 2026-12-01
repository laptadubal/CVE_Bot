"""Отчёт по базе: что реально публикуется.

Нужен, чтобы решить, что исключать. Считает по своей базе, а не по каналу:
историю канала через Bot API прочитать нельзя, а здесь есть все поля.

Запуск:
  python -m app.report            # топ вендоров и продуктов
  python -m app.report --json     # готовый фрагмент для config.json
"""
import argparse
import collections
import json
import sqlite3

from .config import load_config
from .store import DB


def _load():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    rows = c.execute("SELECT payload, sent_at FROM items").fetchall()
    return [json.loads(r["payload"]) for r in rows], [r["sent_at"] for r in rows]


def _key(item):
    """Человекочитаемое имя продукта: вендор + продукт, если есть."""
    vendor = (item.get("vendor") or "").strip()
    product = (item.get("product") or "").strip()
    if vendor and product:
        return f"{vendor} / {product}"
    if product:
        return product
    if vendor:
        return vendor
    # Запасной вариант: первое слово заголовка
    title = (item.get("title") or "").strip()
    return title[:40] if title and title != item.get("id") else "(не определён)"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true", help="вывести фрагмент для config.json")
    ap.add_argument("--top", type=int, default=30)
    args = ap.parse_args()

    cfg = load_config()
    items, sent = _load()
    if not items:
        print("База пуста. Сначала запустите: python -m app.main")
        return

    counter = collections.Counter(_key(i) for i in items)
    kev = sum(1 for i in items if i.get("kev"))
    critical = sum(1 for i in items if (i.get("cvss") or 0) >= 9)
    print(f"Всего записей: {len(items)}   отправлено: {sum(1 for s in sent if s)}")
    print(f"Из CISA KEV: {kev}   с CVSS >= 9.0: {critical}")
    print(f"Исключено сейчас: {', '.join(cfg.get('software_exclude') or []) or 'нет'}")
    print(f"Включено сейчас: {', '.join(cfg.get('software_include') or []) or 'всё подряд'}")
    print()

    if args.json:
        # Предлагаем в исключения то, что встречалось мало и похоже на узкий софт
        rare = [name for name, n in counter.most_common() if n <= 2 and name != "(не определён)"]
        print(json.dumps({"software_exclude": sorted(set(rare))}, ensure_ascii=False, indent=2))
        return

    print(f"{'Продукт':<58} {'шт':>4}")
    print("-" * 64)
    for name, n in counter.most_common(args.top):
        print(f"{name[:57]:<58} {n:>4}")

    unknown = counter.get("(не определён)", 0)
    if unknown:
        print(f"\nБез определённого продукта: {unknown} — по ним фильтр не сработает.")


if __name__ == "__main__":
    main()
