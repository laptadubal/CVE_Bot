"""Группировка новостей по продукту.

Проблема: если по Chrome выходит сразу три уязвимости, в канал уходят три
почти одинаковые новости с разными номерами CVE. Читается как дубли.

Решение: собираем уязвимости одного продукта в одну новость со списком CVE.
"""
import logging

log = logging.getLogger(__name__)


def _norm(text):
    return " ".join((text or "").lower().split())


def group_key(item):
    """Ключ группировки: продукт, иначе вендор, иначе источник."""
    product = _norm(item.get("product"))
    vendor = _norm(item.get("vendor"))
    # Продукт вроде "Debian GNU/Linux" для уязвимости Chrome бесполезен,
    # поэтому сначала смотрим на заголовок — он обычно называет компонент.
    title = _norm(item.get("title"))
    if title:
        for marker in ("google chrome", "microsoft edge", "chromecast", "blink", "dawn",
                       "ozone", "views", "linux kernel", "windows", "exchange"):
            if marker in title:
                return marker
    if product and len(product) > 2:
        return product[:60]
    if vendor:
        return vendor[:60]
    return _norm(item.get("source")) or "?"


def group_items(items, max_groups=15, max_cves=10):
    """Собрать уязвимости одного продукта в одну новость.

    Возвращает список «карточек»: по каждой видно, сколько уязвимостей,
    какие номера CVE, максимальную критичность и как исправлять.
    """
    groups = {}
    for it in items:
        groups.setdefault(group_key(it), []).append(it)

    out = []
    for key, group in groups.items():
        group.sort(key=lambda x: (x.get("cvss") or 0), reverse=True)
        best = group[0]
        cves = [x["id"] for x in group if str(x["id"]).startswith("CVE-")]
        others = [x["id"] for x in group if not str(x["id"]).startswith("CVE-")]

        scores = [x.get("cvss") for x in group if x.get("cvss") is not None]
        cvss = max(scores) if scores else None
        severity = ""
        for x in group:
            if x.get("cvss") == cvss and x.get("severity"):
                severity = x["severity"]
                break

        fixes = []
        for x in group:
            f = (x.get("fix") or "").strip()
            if f and f not in fixes:
                fixes.append(f)

        links = []
        for x in group:
            for l in (x.get("links") or []):
                if l not in links:
                    links.append(l)

        sources = sorted({x.get("source") or "?" for x in group})
        product = best.get("product") or best.get("vendor") or key

        if len(group) == 1:
            headline = best.get("title") or best["id"]
        else:
            headline = f"{len(group)} уязвимостей: {product}"[:120]

        out.append({
            "key": key,
            "cve": (cves[0] if len(cves) == 1
                    else (f"{len(cves)} CVE" if cves else (others[0] if others else key))),
            "cves": (cves + others)[:max_cves],
            "count": len(group),
            "headline": headline[:120],
            "software": product[:120],
            "vendor": best.get("vendor") or "",
            "description": (best.get("description") or "")[:900],
            "extra": [{"id": x["id"], "title": (x.get("title") or "")[:110],
                       "cvss": x.get("cvss")} for x in group[1:max_cves]],
            "cvss": cvss,
            "severity": severity,
            "kev": any(x.get("kev") for x in group),
            "epss": max((x.get("epss") or 0) for x in group) or None,
            "fix": ("; ".join(fixes))[:400],
            "risk": "",
            "links": links[:5],
            "sources": sources,
            "members": [x["id"] for x in group],
            "published": max((x.get("published") or "") for x in group),
        })

    out.sort(key=lambda c: (c.get("kev") or False, c.get("cvss") or 0), reverse=True)
    if len(out) > max_groups:
        out = out[:max_groups]
    merged = sum(c["count"] - 1 for c in out)
    log.info("группировка: %d записей -> %d новостей (объединено %d)",
             len(items), len(out), merged)
    return out
