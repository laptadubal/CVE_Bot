"""Обогащение через LLM: пересказ по-русски только по фактам из источника."""
import json
import logging

import requests

log = logging.getLogger(__name__)

PROMPT = """Ты пишешь короткую новость для ИБ-администраторов на русском языке.
Используй ТОЛЬКО факты из JSON ниже. Ничего не выдумывай. Если поля нет, так и напиши: "не указано".
Верни JSON с полями:
- headline: заголовок до 90 символов
- software: вендор и продукт, версии если есть
- summary: что за уязвимость, 2-3 предложения
- risk: критичность (CVSS, эксплуатируется ли по CISA KEV)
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
        log.warning("LLM вернула не JSON для %s, беру исходные данные", item["id"])
        out = {}
    # Факты берём из источника, а не из ответа модели
    out["cve"] = item["id"]
    out["cvss"] = item.get("cvss")
    out["severity"] = item.get("severity", "")
    out["kev"] = item.get("kev", False)
    out["links"] = item.get("links", [])
    out.setdefault("headline", item["id"])
    return out
