"""Фильтры по софту: исключаем то, чего в организации нет.

Правила из config.json:
  software_exclude — если вендор или продукт совпал, новость не публикуется;
  software_include — если список непустой, публикуется только совпавшее.
Совпадение ищется по вендору, продукту и описанию, без учёта регистра.
"""
import logging

log = logging.getLogger(__name__)


def _haystack(item):
    return " ".join([
        item.get("vendor") or "",
        item.get("product") or "",
        item.get("title") or "",
        item.get("source_org") or "",
        (item.get("description") or "")[:300],
    ]).lower()


def _matches(item, patterns):
    text = _haystack(item)
    return [p for p in patterns if p.lower() in text]


def apply_filters(items, include, exclude):
    keep, dropped = [], []
    for it in items:
        hit = _matches(it, exclude)
        if hit:
            dropped.append((it, hit))
            continue
        if include and not _matches(it, include):
            continue
        keep.append(it)
    if dropped:
        for it, hit in dropped[:10]:
            log.info("исключено %s (%s)", it["id"], ", ".join(hit))
    log.info("после фильтров: %d из %d", len(keep), len(items))
    return keep
