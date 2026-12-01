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

| Источник | Адрес | Что даёт | Формат |
|---|---|---|---|
| **БДУ ФСТЭК** | bdu.fstec.ru/files/documents/vulxml.zip | Русская база, статус устранения, российское ПО | XML в ZIP |
| **NVD** | services.nvd.nist.gov/rest/json/cves/2.0 | CVE, CVSS, CPE, ссылки | JSON API |
| **CISA KEV** | cisa.gov/.../known_exploited_vulnerabilities.json | Эксплуатируется прямо сейчас | JSON |
| **MSRC** | api.msrc.microsoft.com/sug/v2.0 | Windows, Office, патчи вторника | JSON API |
| **Ubuntu USN** | ubuntu.com/security/notices.json | Пакеты Ubuntu | JSON API |
| **Red Hat** | access.redhat.com/hydra/rest/securitydata/cve.json | RHEL, RHSA, пакеты | JSON API |
| **Alpine** | secdb.alpinelinux.org | Исправленные версии пакетов | JSON |
| **GitHub Advisories** | api.github.com/advisories | Open-source зависимости | JSON API |
| **nginx** | nginx.org/en/security_advisories.html | Веб-сервер | HTML |
| **PostgreSQL** | postgresql.org/support/security/ | СУБД | HTML |
| **Apache HTTPD** | httpd.apache.org/security/vulnerabilities_24.html | Веб-сервер | HTML |
| **CISA ICS** | cisa.gov/cybersecurity-advisories/all.xml | Промышленные системы | RSS |
| **Kaspersky ICS CERT** | ics-cert.kaspersky.com/feed/ | АСУ ТП | RSS |
| **CERT-EU** | cert.europa.eu/publications/security-advisories-rss | Бюллетени ЕС | RSS |

Включаются списком `sources` в `config.json`.

### Что не удалось подключить

| Источник | Причина |
|---|---|
| 1С ИТС (its.1c.ru) | требует подписки ИТС и входа. Уязвимости 1С приходят через БДУ ФСТЭК |
| cert.gov.ru (НКЦКИ) | сайт на Bitrix без RSS/API, все известные пути отдают 404 |
| БДУ АСУ ТП | JSON-интерфейс требует токен, публичные пути отдают 404 |
| kernel.org | защита от ботов, 403. Ядро Linux покрывается через NVD (CPE) и БДУ |
| Mozilla, Chrome | Cloudflare блокирует серверные IP |

### Особенность БДУ и TLS

fstec.ru использует российский корневой CA (Минцифры), которого нет в стандартном
наборе доверенных. Бот сначала пытается проверить сертификат по официальному
корню с `gu-st.ru`, и если цепочка не сходится — качает без проверки TLS,
записывая предупреждение в лог. Системное хранилище доверенных сертификатов
не меняется.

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
