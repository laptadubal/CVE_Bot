"""Борьба с дублированием новостей.

Одна и та же уязвимость приходит из нескольких источников и под разными
идентификаторами: NVD даёт CVE-номер, БДУ — свой BDU:YYYY-NNNNN, ленты CERT
и ICS — идентификатор бюллетеня. Поэтому дедупликации по одному лишь id мало.

Здесь два механизма:
  collapse()  — склеивает записи об одной уязвимости в одну перед отправкой;
  cve_key()   — вычисляет ключ уязвимости: CVE-номер, если он где-то указан.
"""
import logging
import re

log = logging.getLogger(__name__)

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def cves_in(item):
    """Все CVE-номера, упомянутые в записи, включая её собственный id."""
    text = " ".join([
        str(item.get("id", "")),
        item.get("title") or "",
        item.get("description") or "",
        " ".join(item.get("links") or []),
    ])
    return sorted({m.upper() for m in CVE_RE.findall(text)})


def cve_key(item):
    """Ключ уязвимости: сам CVE-номер, если он известен.

    Благодаря этому запись БДУ без CVE и запись NVD с CVE, описывающие
    одно и то же, могут быть сопоставлены.
    """
    own = str(item.get("id", "")).upper()
    if own.startswith("CVE-"):
        return own
    found = cves_in(item)
    return found[0] if found else str(item.get("id", ""))


def _richness(item):
    """Насколько запись информативна — чтобы выбрать лучшую из группы."""
    score = 0
    if item.get("cvss") is not None:
        score += 4
    if item.get("fix"):
        score += 3
    if item.get("vendor") or item.get("product"):
        score += 2
    if len(item.get("description") or "") > 120:
        score += 2
    if str(item.get("id", "")).startswith("CVE-"):
        score += 3
    if item.get("kev"):
        score += 2
    return score


def collapse(items):
    """Склеить записи об одной уязвимости.

    Из группы выбирается самая информативная запись, а к ней добавляются
    источники и ссылки остальных — чтобы в новости было видно происхождение.
    """
    groups = {}
    for it in items:
        groups.setdefault(cve_key(it), []).append(it)

    out, merged = [], 0
    for key, group in groups.items():
        if len(group) == 1:
            out.append(group[0])
            continue
        merged += len(group) - 1
        best = max(group, key=_richness)
        sources = sorted({g.get("source") or "?" for g in group})
        links = []
        for g in group:
            for l in (g.get("links") or []):
                if l not in links:
                    links.append(l)
        best["sources"] = sources
        best["links"] = links[:5]
        # подтягиваем признаки, которых нет в выбранной записи
        if best.get("cvss") is None:
            for g in group:
                if g.get("cvss") is not None:
                    best["cvss"] = g["cvss"]
                    best["severity"] = g.get("severity") or best.get("severity", "")
                    break
        if not best.get("fix"):
            for g in group:
                if g.get("fix"):
                    best["fix"] = g["fix"]
                    break
        if not best.get("vendor") and not best.get("product"):
            for g in group:
                if g.get("vendor") or g.get("product"):
                    best["vendor"] = g.get("vendor") or ""
                    best["product"] = g.get("product") or ""
                    break
        if any(g.get("kev") for g in group):
            best["kev"] = True
        out.append(best)

    if merged:
        log.info("склеено дублей: %d (осталось %d)", merged, len(out))
    return out


def drop_known(items, known_cves):
    """Убрать записи, чья уязвимость уже отправлена ранее."""
    if not known_cves:
        return items
    out, dropped = [], 0
    for it in items:
        found = set(cves_in(it))
        if found and found <= known_cves:
            dropped += 1
            continue
        out.append(it)
    if dropped:
        log.info("пропущено как уже отправленное: %d", dropped)
    return out
