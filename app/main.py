"""Точка входа: сбор, обогащение, карточка, публикация.

Запуск:
  python -m app.main            # плановый дайджест (раз в 3 часа, по cron/systemd)
  python -m app.main --urgent   # срочный режим (раз в час): KEV и CVSS >= urgent_cvss
  python -m app.main --dry-run  # без отправки в мессенджеры
"""
import argparse
import logging
import os

from . import dedup, enrich, express, feeds, filters, group, render, sources, store, telegram
from .config import ROOT, load_config, load_env

log = logging.getLogger("digest")


def _text_of(card, it):
    return (
        f"{card.get('headline', it['id'])}\nCVE: {it['id']}\n"
        f"Софт: {card.get('software', 'не указано')}\n"
        f"Риск: {card.get('risk', 'не указано')}\n"
        f"Исправление: {card.get('fix', 'не указано')}\n\n"
        + "\n".join(card.get("links", [])[:3])
    )


def _deliver_group(c, card, src, img, channels):
    """Разослать новость о группе, ведя учёт по каналам.

    Ключом учёта служит первая запись группы: если она уже ушла в канал,
    повторять не нужно.
    """
    members = src.get("members") or [src.get("cve") or "?"]
    return _deliver(c, card, {"id": members[0]}, img, channels)


def _deliver(c, card, it, img, channels):
    """Разослать новость, пропуская каналы, куда она уже ушла.

    Если новость ушла в Telegram, но не ушла в eXpress, повторная попытка
    не должна слать её в Telegram второй раз.
    """
    done = store.sent_channels_for(c, it["id"])
    errors = []
    if "telegram" in channels and "telegram" not in done:
        try:
            mid = telegram.send_card(os.environ["TELEGRAM_CHAT_ID"], card, img)
            store.mark_channel(c, it["id"], "telegram", mid)
        except Exception as e:
            log.warning("Telegram: карточка не ушла (%s), отправляю текстом", str(e)[:120])
            try:
                mid = telegram.send_text(os.environ["TELEGRAM_CHAT_ID"], _text_of(card, it))
                store.mark_channel(c, it["id"], "telegram", mid)
            except Exception as e2:
                errors.append(f"telegram: {e2}")
    if "express" in channels and "express" not in done:
        try:
            store.mark_channel(c, it["id"], "express", express.send_card(card))
        except Exception as e:
            errors.append(f"express: {e}")
    return errors


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--urgent", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    load_env()
    cfg = load_config()
    api_key = os.environ.get("NVD_API_KEY")
    channels = [ch for ch in cfg.get("channels", ["telegram"]) if ch == "telegram" or os.environ.get("EXPRESS_BOT_ID")]

    c = store.conn()
    hours = cfg["urgent_lookback_hours"] if args.urgent else cfg["nvd_lookback_hours"]
    found = sources.fetch_kev(cfg["kev_days"]) + sources.fetch_nvd(hours, cfg["min_cvss"], api_key)
    # Дополнительные источники: у каждого свой период, поэтому передаём days.
    # БДУ АСУ ТП обновляется редко, ей нужно широкое окно.
    src_days = cfg.get("source_days", 14)
    asutp_days = cfg.get("asutp_days", 400)
    bdu_days = cfg.get("bdu_days", src_days)
    for name in (cfg.get("sources") or []):
        kwargs = {"days": src_days, "repos": cfg.get("github_repos") or []}
        if name == "bdu_asutp":
            kwargs["days"] = asutp_days
        elif name == "bdu":
            kwargs["days"] = bdu_days
        try:
            found += feeds.collect_all([name], **kwargs)
        except Exception as e:
            log.warning("источник %s не сработал: %s", name, str(e)[:140])

    # Склейка дублей: одна уязвимость из разных источников — одна новость
    found = dedup.collapse(found)

    # Общий порог по CVSS: записи без оценки (бюллетени CERT) оставляем,
    # иначе из выдачи пропадут оперативные предупреждения без балла.
    threshold = cfg["urgent_cvss"] if args.urgent else cfg["min_cvss"]
    before = len(found)
    found = [it for it in found if it.get("cvss") is None or it["cvss"] >= threshold]
    log.info("по порогу CVSS>=%s: %d из %d", threshold, len(found), before)

    # Лимит на источник: у бюллетеней без CVSS порог не срабатывает,
    # поэтому иначе один источник может забить всю очередь.
    per_source = cfg.get("max_per_source", 40)
    grouped = {}
    for it in found:
        grouped.setdefault(it.get("source", "?"), []).append(it)
    capped = []
    for src, items in grouped.items():
        items.sort(key=lambda x: x.get("published") or "", reverse=True)
        if len(items) > per_source:
            log.info("источник %s: %d записей, берём %d свежих", src, len(items), per_source)
        capped += items[:per_source]
    found = capped

    found = dedup.drop_known(found, store.known_cves(c))
    found = filters.apply_filters(found, cfg.get("software_include") or [], cfg.get("software_exclude") or [])
    # EPSS: вероятность эксплуатации в ближайшие 30 дней, помогает с приоритетами
    found = feeds.enrich_epss(found)
    store.upsert(c, found)
    log.info("новых записей в выборке: %d", len(found))

    # Группируем: несколько уязвимостей одного продукта — одна новость
    limit = cfg["max_items_per_run"]
    pending_items = store.pending(c, args.urgent, cfg["urgent_cvss"], limit * 5)
    cards = group.group_items(pending_items, max_groups=limit)
    log.info("к отправке: %d новостей (из %d записей) в каналы: %s",
             len(cards), len(pending_items), ", ".join(channels))

    for card in cards:
        head = card.get("cve") or card.get("key")
        enriched = enrich.enrich(
            card,
            os.environ["LLM_API_BASE"],
            os.environ["LLM_API_KEY"],
            os.environ.get("LLM_MODEL", "gemini-2.5-flash-lite"),
        )
        # имя файла должно быть уникальным: у разных групп бывает одна подпись
        import hashlib as _h
        import re as _re
        slug = _re.sub(r"[^\w.-]+", "_", str(card.get("key") or head))[:48]
        uniq = _h.sha1(str(card.get("members")).encode()).hexdigest()[:8]
        img = render.render(enriched, ROOT / "data" / "cards" / f"{slug}_{uniq}.jpg")
        if args.dry_run:
            log.info("dry-run: %-18s %d записей -> %s", head, card.get("count", 1), img)
            continue
        # новость считается отправленной, если ушла во все каналы
        errors = _deliver_group(c, enriched, card, img, channels)
        if errors:
            log.error("%s: ошибки доставки: %s", head, "; ".join(errors)[:200])
            continue
        for member in card.get("members", []):
            store.mark_sent(c, member)
        log.info("отправлено: %s (%d записей)", head, card.get("count", 1))


if __name__ == "__main__":
    main()
