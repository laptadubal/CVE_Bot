# CVE Digest Bot

Дайджест уязвимостей для ИБ-администраторов: собирает CVE из открытых источников,
пересказывает по-русски через LLM и публикует в Telegram-канал.

## Что делает

- **Каждые 3 часа**: собирает свежие CVE с CVSS ≥ 7 и публикует в Telegram и eXpress.
- **Группирует по продукту**: три уязвимости Chrome — это одна новость со списком
  номеров CVE, а не три почти одинаковых сообщения.
- **Каждый час**: срочная проверка — уязвимости из CISA KEV и CVE с CVSS ≥ 9 уходят сразу.
- Одна уязвимость публикуется один раз: дедупликация по CVE-ID в SQLite.
- Текст новости пересказывает LLM, но CVE, CVSS и ссылки берутся из источника, а не из ответа модели.
- Если новость не ушла хотя бы в один канал, она не помечается отправленной и уйдёт снова.

## Источники

| Источник | Адрес | Что даёт | Формат |
|---|---|---|---|
| **БДУ ФСТЭК** | bdu.fstec.ru/files/documents/vulxml.zip | Русская база, статус устранения, российское ПО | XML в ZIP |
| **БДУ АСУ ТП** | bduasutp.fstec.ru/bdu-service/api/v1/ | Промышленные системы (BDA:YYYY-NNN) | JSON API |
| **NVD** | services.nvd.nist.gov/rest/json/cves/2.0 | CVE, CVSS, CPE, ссылки | JSON API |
| **CISA KEV** | cisa.gov/.../known_exploited_vulnerabilities.json | Эксплуатируется прямо сейчас | JSON |
| **MSRC** | api.msrc.microsoft.com/sug/v2.0 | Windows Server, Exchange, Office, патчи вторника | JSON API |
| **Ubuntu USN** | ubuntu.com/security/notices.json | Пакеты Ubuntu | JSON API |
| **Red Hat** | access.redhat.com/hydra/rest/securitydata/cve.json | RHEL, RHSA, пакеты | JSON API |
| **Alpine** | secdb.alpinelinux.org | Исправленные версии пакетов | JSON |
| **GitHub Advisories** | api.github.com/advisories | Open-source зависимости | JSON API |
| **GitHub по репозиториям** | api.github.com/repos/{repo}/security-advisories | Harbor, Docker, PHP, Grafana, MODX и др. | JSON API |
| **GitLab** | about.gitlab.com/security-releases.xml | CVE из патч-релизов, номера извлекаются из тела ленты | RSS |
| **nginx** | nginx.org/en/security_advisories.html | Веб-сервер | HTML |
| **PostgreSQL** | postgresql.org/support/security/ | СУБД | HTML |
| **Apache HTTPD** | httpd.apache.org/security/vulnerabilities_24.html | Веб-сервер | HTML |
| **CISA ICS** | cisa.gov/cybersecurity-advisories/all.xml | Промышленные системы | RSS |
| **Kaspersky ICS CERT** | ics-cert.kaspersky.com/feed/ | АСУ ТП | RSS |
| **CERT-EU** | cert.europa.eu/publications/security-advisories-rss | Бюллетени ЕС | RSS |

Обогащение:

| Источник | Что добавляет |
|---|---|
| **EPSS** (api.first.org) | Вероятность эксплуатации в ближайшие 30 дней |

Включаются списком `sources` в `config.json`.

### Защита от дублей

Четыре независимых механизма:

1. **Дедупликация по CVE-ID** — одна уязвимость публикуется один раз.
2. **Разворачивание бюллетеней** — ленты CERT и ICS описывают сразу несколько CVE;
   бот разбивает их на отдельные записи, чтобы они схлопнулись с данными NVD и БДУ,
   а не пришли второй раз под идентификатором бюллетеня.
3. **Склейка по продукту** (`app/dedup.py`) — если одна уязвимость всё же пришла
   из разных источников, остаётся самая информативная запись, а источники и ссылки
   объединяются.
4. **Учёт по каналам** — если новость ушла в Telegram, но не ушла в eXpress,
   повторная попытка не отправит её в Telegram второй раз.

Отдельно `app/cleanup.py` показывает и снимает накопившиеся дубли в очереди.

## Как это устроено без лишней нагрузки

- **БДУ ФСТЭК**: у выгрузки есть `ETag`. Бот делает HEAD-запрос, и если выгрузка
  не менялась — разбор не запускается вовсе. При изменении читается полный дамп
  (101 254 записи, около 2 минут), а не только хвост: БДУ правит старые записи,
  когда появляется информация об устранении, и такие записи лежат в середине файла.
- **Лимит на источник** (40 свежих записей) не даёт одному источнику забить очередь.
- **EPSS** запрашивается пачками по 100 CVE.

### TLS для сайтов ФСТЭК

`fstec.ru` использует российский УЦ Минцифры. Бот собирает доверенный набор сам:
корень с официальной раздачи `gu-st.ru` плюс промежуточный сертификат по ссылке
CA Issuers из расширения AIA самого сертификата. Проверка TLS настоящая,
системное хранилище не меняется.

### Что не удалось подключить

| Источник | Причина |
|---|---|
| 1С ИТС (its.1c.ru) | требует подписки ИТС и входа. Уязвимости 1С и Bitrix приходят через БДУ ФСТЭК |
| cert.gov.ru (НКЦКИ) | сайт на Bitrix без RSS/API, все известные пути отдают 404 |
| kernel.org | защита от ботов, 403. Ядро Linux покрывается через NVD (CPE) и БДУ |
| Mozilla, Chrome | Cloudflare блокирует серверные IP |
| VMware / Broadcom | защита от ботов, 403. Покрывается через NVD по CPE и БДУ |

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

### Telegram: прямой доступ вместо релея

Домен `*.workers.dev` блокируется по SNI, из-за чего Cloudflare-релей перестаёт
работать. Проверено: `cloudflare.com` и `1.1.1.1` отвечают, а `workers.dev` — нет,
TLS-рукопожатие с релеем обрывается.

Рабочее решение: обращаться к Telegram напрямую, привязав `api.telegram.org`
к доступному IP дата-центра:

```
149.154.167.220 api.telegram.org
```

и указав `TELEGRAM_API_BASE=https://api.telegram.org/bot`. Прямой API не режет
размер запроса, поэтому `CARD_MAX_BYTES` можно поднять (по умолчанию 200000).
Запись в `/etc/hosts` проверяется перед каждым запуском через `ExecStartPre`.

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
app/dedup.py     склейка дублей, ключ уязвимости по CVE
app/group.py     группировка уязвимостей одного продукта в одну новость
app/report.py    отчёт: что публикуется, кандидаты на исключение
app/cleanup.py   разовая чистка очереди от дублей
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
