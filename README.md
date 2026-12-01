# CVE Digest Bot

Дайджест уязвимостей для ИБ-администраторов: собирает CVE из открытых источников,
пересказывает по-русски через LLM и публикует в Telegram-канал.

## Что делает

- **Каждые 3 часа**: собирает свежие CVE с CVSS ≥ 7 и публикует в Telegram и eXpress.
- **Каждый час**: срочная проверка — уязвимости из CISA KEV и CVE с CVSS ≥ 9 уходят сразу.
- Одна уязвимость публикуется один раз: дедупликация по CVE-ID в SQLite.
- Текст новости пересказывает LLM, но CVE, CVSS и ссылки берутся из источника, а не из ответа модели.
- Если новость не ушла хотя бы в один канал, она не помечается отправленной и уйдёт снова.

## Источники

| Источник | Что даёт |
|---|---|
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Уязвимости, которые уже эксплуатируют |
| [NVD](https://nvd.nist.gov/) | CVE, CVSS, вендор, продукт, ссылки на патчи |

Планируется: БДУ ФСТЭК, MSRC, Ubuntu USN, ядро Linux, 1С, cert.gov.ru.

## Каналы

| Канал | Как работает |
|---|---|
| Telegram | через Cloudflare-релей, карточка-картинка + подпись |
| eXpress | через BotX API, текстовое сообщение |

Включаются полем `channels` в `config.json`. Падение одного канала не мешает другому.

### eXpress: важное

- В админке eXpress должен быть **включён «вход по устаревшему токену»**. Без него
  сервер выдаёт токен, но отвечает `401 unauthorized` на любой запрос.
- Токен: `GET /api/v2/botx/bots/{bot_id}/token?signature={sig}`,
  где `sig = base16(HMAC-SHA256(secret_key, bot_id))`.
- Отправка: `POST /api/v4/botx/notifications/direct`, `Authorization: Bearer {token}`.
  В теле обязательно `notification.status = "ok"`.
- Ответ `202` и `sync_id` означают лишь приём задачи, а не доставку.
- Бот должен быть участником чата, иначе придёт `bot_is_not_a_chat_member`.

## Структура

```
app/sources.py   сбор из CISA KEV и NVD, разбор вендора и продукта
app/filters.py   включение и исключение по софту
app/store.py     SQLite: что уже видели и отправили
app/enrich.py    пересказ через LLM (факты не выдумываются)
app/render.py    карточка-картинка (шаблон Pillow)
app/telegram.py  публикация в Telegram
app/express.py   публикация в eXpress через BotX
app/report.py    отчёт: что публикуется, кандидаты на исключение
app/main.py      точка входа
```

## Запуск

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp env.example .env    # заполнить своими значениями
.venv/bin/python -m app.main --dry-run   # прогон без отправки
.venv/bin/python -m app.main             # плановый дайджест
.venv/bin/python -m app.main --urgent    # срочная проверка
.venv/bin/python -m app.report           # что публикуется сейчас
.venv/bin/python -m app.report --json    # кандидаты в исключения для config.json
```

## Настройка

`config.json`:
- `channels` — куда публиковать: `telegram`, `express`;
- `min_cvss` — минимальный балл для попадания в дайджест (по умолчанию 7.0);
- `urgent_cvss` — порог срочности (по умолчанию 9.0);
- `nvd_lookback_hours`, `urgent_lookback_hours` — глубина выборки;
- `kev_days` — за сколько дней брать записи CISA KEV;
- `max_items_per_run` — ограничение на число новостей за прогон;
- `software_include` / `software_exclude` — фильтры по софту (пустые списки = без фильтра).

Порядок работы с фильтрами: сначала собираем всё, потом смотрим `app.report`
и вносим лишнее в `software_exclude`.

## Особенности

- Тело запроса через Cloudflare-релей ограничено ~25 КБ, поэтому карточки
  сжимаются в JPEG под этот лимит. Если картинка не ушла, новость уходит текстом.
- В eXpress картинки не отправляются: BotX ждёт вложение в base64 внутри JSON.
- У части CVE из NVD ещё нет CPE. Вендор и продукт тогда разбираются из описания
  и домена источника — этого хватает для фильтрации.
- Секреты хранятся в `.env` (права 600) и не коммитятся.
