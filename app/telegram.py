"""Публикация в Telegram-канал через Cloudflare-релей."""
import logging
import os
import time

import requests

log = logging.getLogger(__name__)


def _base():
    return os.environ["TELEGRAM_API_BASE"].rstrip("/")


def _token():
    return os.environ["TELEGRAM_BOT_TOKEN"]


def _post(method, data, files=None, attempts=3):
    last = None
    for i in range(attempts):
        try:
            r = requests.post(
                f"{_base()}{_token()}/{method}",
                data=data,
                files=files,
                timeout=60,
            )
            body = r.json()
            if body.get("ok"):
                return body["result"]
            last = RuntimeError(f"Telegram: {body.get('description')}")
        except Exception as e:  # сеть или обрыв релея
            last = e
            log.warning("%s: попытка %d не удалась: %s", method, i + 1, str(e)[:120])
        time.sleep(2 * (i + 1))
        # файл мог быть прочитан, поэтому возвращаем указатель в начало
        if files:
            for f in files.values():
                f[1].seek(0)
    raise last


def _cve_line(card):
    """Строка с номерами CVE. В группе их несколько."""
    cves = card.get("cves") or []
    if not cves:
        return f"<b>CVE:</b> {card.get('cve', '')}"
    shown = ", ".join(cves[:5])
    tail = f" и ещё {len(cves) - 5}" if len(cves) > 5 else ""
    return f"<b>CVE:</b> {shown}{tail}"


def send_card(chat_id, card, image_path):
    caption = (
        f"<b>{card.get('headline', card.get('cve', ''))}</b>\n"
        + _cve_line(card)
        + (f"  ·  <b>CVSS:</b> {card['cvss']}" if card.get("cvss") is not None else "")
        + ("  ·  <b>KEV: да</b>" if card.get("kev") else "")
        + (f"  ·  <b>EPSS:</b> {card['epss']:.0%}" if card.get("epss") else "")
        + f"\n\n<b>Софт:</b> {card.get('software', 'не указано')}"
        + f"\n<b>Риск:</b> {card.get('risk', 'не указано')}"
        + f"\n<b>Исправление:</b> {card.get('fix', 'не указано')}"
        + ("\n<b>Источники:</b> " + ", ".join(card.get("sources", [])[:4]) if card.get("sources") else "")
        + "\n\n" + "\n".join(card.get("links", [])[:3])
    )[:1024]
    with open(image_path, "rb") as f:
        res = _post(
            "sendPhoto",
            {"chat_id": chat_id, "caption": caption, "parse_mode": "HTML"},
            files={"photo": ("card.jpg", f, "image/jpeg")},
        )
    return res["message_id"]


def send_text(chat_id, text):
    res = _post("sendMessage", {"chat_id": chat_id, "text": text[:4000], "parse_mode": "HTML"})
    return res["message_id"]
