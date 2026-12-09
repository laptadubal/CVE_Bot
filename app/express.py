"""Публикация в eXpress через BotX API.

Схема (проверена на сервере express.lsr.ru):
  1. Токен: GET /api/v2/botx/bots/{bot_id}/token?signature={sig}
     где sig = base16(HMAC-SHA256(secret_key, bot_id)) — заголовок capital HEX.
  2. Отправка: POST /api/v4/botx/notifications/direct
     с заголовком Authorization: Bearer {token}.
     Ответ 202 Accepted и sync_id — это только приём задачи, не доставка.

Требуется включённый в админке eXpress режим входа по устаревшему токену.
"""
import base64
import hashlib
import html
import hmac
import logging
import os
import re
import time

import requests

log = logging.getLogger(__name__)

_TAG = re.compile(r"</?[a-zA-Z][^>]*>")


def _plain(text):
    """eXpress не понимает HTML и показывает теги как обычный текст."""
    return html.unescape(_TAG.sub("", text or ""))

_token_cache = {"value": None, "fetched_at": 0.0}
TOKEN_TTL = 3000  # токен переиспользуем, чтобы не дёргать сервер каждый раз


def _base():
    return os.environ["EXPRESS_BASE_URL"].rstrip("/")


def _signature(bot_id, secret):
    digest = hmac.new(secret.encode(), bot_id.encode(), hashlib.sha256).digest()
    return base64.b16encode(digest).decode()


def get_token(force=False):
    """Токен бота через legacy-эндпоинт (как в официальной библиотеке pybotx)."""
    now = time.time()
    if not force and _token_cache["value"] and now - _token_cache["fetched_at"] < TOKEN_TTL:
        return _token_cache["value"]
    bot_id = os.environ["EXPRESS_BOT_ID"]
    secret = os.environ["EXPRESS_SECRET_KEY"]
    r = requests.get(
        f"{_base()}/api/v2/botx/bots/{bot_id}/token",
        params={"signature": _signature(bot_id, secret)},
        timeout=30,
    )
    r.raise_for_status()
    body = r.json()
    if body.get("status") != "ok":
        raise RuntimeError(f"eXpress: не удалось получить токен: {body}")
    _token_cache.update(value=body["result"], fetched_at=now)
    return body["result"]


def _post(payload, attempts=3):
    last = None
    for i in range(attempts):
        try:
            r = requests.post(
                f"{_base()}/api/v4/botx/notifications/direct",
                headers={
                    "Authorization": f"Bearer {get_token()}",
                    "Content-Type": "application/json",
                },
                json=payload,
                timeout=45,
            )
            if r.status_code == 401:  # токен мог протухнуть
                get_token(force=True)
                raise RuntimeError("eXpress: 401, токен обновлён, повтор")
            r.raise_for_status()
            body = r.json()
            if body.get("status") != "ok":
                raise RuntimeError(f"eXpress: {body}")
            # 202 + sync_id означает лишь приём задачи, доставка подтверждается колбеком
            return body["result"].get("sync_id")
        except Exception as e:
            last = e
            log.warning("eXpress: попытка %d не удалась: %s", i + 1, str(e)[:150])
            time.sleep(2 * (i + 1))
    raise last


def send_text(text, chat_id=None):
    """Отправить текстовое сообщение (лимит 4096 символов). Разметка снимается."""
    chat = chat_id or os.environ["EXPRESS_CHAT_ID"]
    return _post({
        "group_chat_id": chat,
        "notification": {"status": "ok", "body": _plain(text)[:4096]},
    })


def send_card(card, image_path=None):
    """Отправить новость об уязвимости.

    Картинка не прикладывается: у BotX вложение ожидается в base64 внутри JSON,
    а держать это в теле запроса дороже, чем польза. Текст самодостаточен.
    """
    lines = [
        f"{card.get('headline', card['cve'])}",
        f"CVE: {card['cve']}"
        + (f"  ·  CVSS: {card['cvss']}" if card.get("cvss") is not None else "")
        + ("  ·  KEV: да" if card.get("kev") else ""),
        "",
        f"Софт: {card.get('software', 'не указано')}",
        f"Риск: {card.get('risk', 'не указано')}",
        f"Исправление: {card.get('fix', 'не указано')}",
        "",
        *card.get("links", [])[:3],
    ]
    return send_text("\n".join(lines))
