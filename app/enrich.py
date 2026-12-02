"""Обогащение через LLM: пересказ по-русски только по фактам из источника.

Одна новость может описывать несколько уязвимостей одного продукта,
поэтому в запрос попадает и список CVE, и краткие сведения по каждой.
"""
import json
import logging

import requests

log = logging.getLogger(__name__)

PROMPT = """Ты пишешь короткую новость для ИБ-администраторов на русском языке.
Используй ТОЛЬКО факты из JSON ниже. Ничего не выдумывай. Если поля нет, напиши "не указано".
Верни JSON с полями:
- headline: заголовок до 90 символов (если уязвимостей несколько, отрази это)
- software: вендор и продукт, версии если есть
- summary: что за уязвимость или уязвимости, 2-4 предложения
- risk: критичность (CVSS, EPSS, эксплуатируется ли по CISA KEV)
- fix: как исправить или обойти; если исправления нет, так и напиши

Данные:
{data}
"""


def enrich(item, api_base, api_key, model):
    payload = {
        "model": model,
        "messages": [{"role": "user", "content": PROMPT.format(data=json.dumps(item, ensure_ascii=False))}],
        "temperature": 0.1,
        "response_format": {"type": "json_object"},
    }
    r = requests.post(
        f"{api_base.rstrip('/')}/chat/completions",
        headers={"Authorization": f"Bearer {api_key}"},
        json=payload,
        timeout=90,
    )
    r.raise_for_status()
    text = r.json()["choices"][0]["message"]["content"]
    try:
        out = json.loads(text)
    except json.JSONDecodeError:
        log.warning("LLM вернула не JSON для %s, беру исходные данные", item.get("id"))
        out = {}

    # Факты берём из источника, а не из ответа модели
    is_group = "cves" in item and item.get("count", 1) > 1
    out["cve"] = item.get("cve") or item.get("id") or ""
    out["cves"] = item.get("cves") or []
    out["count"] = item.get("count", 1)
    out["cvss"] = item.get("cvss")
    out["severity"] = item.get("severity", "")
    out["kev"] = item.get("kev", False)
    out["epss"] = item.get("epss")
    out["links"] = item.get("links", [])
    out["sources"] = item.get("sources") or []
    if is_group:
        # для группы заголовок считаем сами: он должен сказать, сколько уязвимостей
        out["headline"] = item.get("headline") or f"{item['count']} уязвимостей"
    out.setdefault("headline", item.get("headline") or out["cve"])
    out.setdefault("software", item.get("software", "не указано"))
    return out
