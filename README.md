# CVE Digest Bot

Дайджест уязвимостей для ИБ-администраторов: собирает CVE из открытых источников,
пересказывает по-русски через LLM и публикует в Telegram-канал.

## Что делает

- **Каждые 3 часа**: собирает свежие CVE с CVSS ≥ 7 и публикует карточки в канал.
- **Каждый час**: срочная проверка — уязвимости из CISA KEV и CVE с CVSS ≥ 9 уходят сразу.
- Одна уязвимость публикуется один раз: дедупликация по CVE-ID в SQLite.
- Текст новости пересказывает LLM, но CVE, CVSS и ссылки берутся из источника, а не из ответа модели.

## Источники

| Источник | Что даёт |
|---|---|
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Уязвимости, которые уже эксплуатируют |
| [NVD](https://nvd.nist.gov/) | CVE, CVSS, вендор, продукт, ссылки на патчи |

Планируется: БДУ ФСТЭК, MSRC, Ubuntu USN, ядро Linux, 1С, cert.gov.ru.

## Структура

```
app/sources.py   сбор из CISA KEV и NVD
app/store.py     SQLite: что уже видели и отправили
app/enrich.py    пересказ через LLM (факты не выдумываются)
app/render.py    карточка-картинка (шаблон Pillow)
app/telegram.py  публикация в канал
app/main.py      точка входа
```

## Запуск

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp env.example .env    # заполнить своими значениями
.venv/bin/python -m app.main --dry-run   # прогон без отправки
.venv/bin/python -m app.main             # плановый дайджест
.venv/bin/python -m app.main --urgent    # срочная проверка
```

## Настройка

`config.json`:
- `min_cvss` — минимальный балл для попадания в дайджест (по умолчанию 7.0);
- `urgent_cvss` — порог срочности (по умолчанию 9.0);
- `nvd_lookback_hours`, `urgent_lookback_hours` — глубина выборки;
- `kev_days` — за сколько дней брать записи CISA KEV;
- `max_items_per_run` — ограничение на число новостей за прогон;
- `software_include` / `software_exclude` — фильтры по софту (пустые списки = без фильтра).

## Особенности

- Тело запроса через Cloudflare-релей ограничено ~25 КБ, поэтому карточки
  сжимаются в JPEG под этот лимит. Если картинка не ушла, новость уходит текстом.
- Секреты хранятся в `.env` (права 600) и не коммитятся.
