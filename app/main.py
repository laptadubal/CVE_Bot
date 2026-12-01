"""Точка входа: сбор, обогащение, карточка, публикация.

Запуск:
  python -m app.main            # плановый дайджест (раз в 3 часа, по cron/systemd)
  python -m app.main --urgent   # срочный режим (раз в час): KEV и CVSS >= urgent_cvss
  python -m app.main --dry-run  # без отправки в мессенджеры
"""
import argparse
import logging
import os

from . import enrich, express, feeds, filters, render, sources, store, telegram
from .config import ROOT, load_config, load_env

log = logging.getLogger("digest")


def _deliver(card, it, img, channels):
    """Разослать новость во все включённые каналы. Падение одного не мешает другим."""
    errors = []
    if "telegram" in channels:
        try:
            telegram.send_card(os.environ["TELEGRAM_CHAT_ID"], card, img)
        except Exception as e:
            log.warning("Telegram: карточка не ушла (%s), отправляю текстом", str(e)[:120])
            try:
                telegram.send_text(
                    os.environ["TELEGRAM_CHAT_ID"],
                    f"{card.get('headline', it['id'])}\nCVE: {it['id']}\n"
                    f"Софт: {card.get('software', 'не указано')}\n"
                    f"Риск: {card.get('risk', 'не указано')}\n"
                    f"Исправление: {card.get('fix', 'не указано')}\n\n"
                    + "\n".join(card.get("links", [])[:3]),
                )
            except Exception as e2:
                errors.append(f"telegram: {e2}")
    if "express" in channels:
        try:
            express.send_card(card)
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

    found = filters.apply_filters(found, cfg.get("software_include") or [], cfg.get("software_exclude") or [])
    # EPSS: вероятность эксплуатации в ближайшие 30 дней, помогает с приоритетами
    found = feeds.enrich_epss(found)
    store.upsert(c, found)
    log.info("новых записей в выборке: %d", len(found))

    items = store.pending(c, args.urgent, cfg["urgent_cvss"], cfg["max_items_per_run"])
    log.info("к отправке: %d в каналы: %s", len(items), ", ".join(channels))

    for it in items:
        card = enrich.enrich(
            it,
            os.environ["LLM_API_BASE"],
            os.environ["LLM_API_KEY"],
            os.environ.get("LLM_MODEL", "gemini-2.5-flash-lite"),
        )
        img = render.render(card, ROOT / "data" / "cards" / f"{it['id']}.jpg")
        if args.dry_run:
            log.info("dry-run: %s -> %s", it["id"], img)
            continue
        errors = _deliver(card, it, img, channels)
        if errors:
            # Не отмечаем отправленным, чтобы новость ушла при следующем прогоне
            log.error("%s: ошибки доставки: %s", it["id"], "; ".join(errors)[:300])
            continue
        store.mark_sent(c, it["id"])
        log.info("отправлено: %s", it["id"])


if __name__ == "__main__":
    main()
