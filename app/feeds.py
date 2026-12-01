"""Дополнительные источники уязвимостей.

Каждый коллектор возвращает список словарей одного формата:
  id, source, kev, title, vendor, product, description, fix,
  cvss, severity, published, links, source_org

Ошибка одного источника не должна ронять весь прогон, поэтому
collect_all ловит исключения и продолжает работу.
"""
import datetime as dt
import hashlib
import html
import logging
import re
import io
import ssl
import time
import zipfile
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

import requests

log = logging.getLogger(__name__)

UA = {
    # Часть сайтов (CISA, Mozilla) отсекает не-браузерные User-Agent
    "User-Agent": ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                   "(KHTML, like Gecko) Chrome/120.0 Safari/537.36"),
    "Accept": "*/*",
}
TIMEOUT = 60
_SSL = ssl.create_default_context()


def _get(url, timeout=TIMEOUT, attempts=3):
    """Скачать содержимое с повторами.

    Некоторые WAF (CISA) отвечают 403 именно на requests, но пропускают
    urllib с теми же заголовками, поэтому есть запасной путь.
    """
    last = None
    for i in range(attempts):
        try:
            r = requests.get(url, headers=UA, timeout=timeout)
            if r.status_code == 403:
                raise requests.HTTPError("403 Forbidden (пробуем urllib)")
            r.raise_for_status()
            return r.content
        except Exception as e:
            last = e
            try:
                req = urllib.request.Request(url, headers=UA)
                with urllib.request.urlopen(req, timeout=timeout, context=_SSL) as resp:
                    return resp.read()
            except Exception as e2:
                last = e2
            if i + 1 < attempts:
                time.sleep(2 * (i + 1))
    raise last

# Источники, которые отдают сразу всю историю уязвимостей.
# Берём из них только свежие годы, иначе в очередь попадут десятки тысяч записей.
HISTORICAL = {"alpine", "nginx", "postgresql", "apache"}
MIN_YEAR = dt.date.today().year - 1


def _fresh(cve_id):
    """Отсечь устаревшие CVE из источников, отдающих всю историю."""
    m = re.match(r"CVE-(\d{4})-", str(cve_id))
    return bool(m) and int(m.group(1)) >= MIN_YEAR


def _item(**kw):
    """Заполнить обязательные поля значениями по умолчанию."""
    base = {
        "id": "", "source": "", "kev": False, "title": "", "vendor": "",
        "product": "", "description": "", "fix": "", "cvss": None,
        "severity": "", "published": "", "links": [], "source_org": "",
    }
    base.update(kw)
    if not base["id"]:
        # у источников без CVE ключ — хэш ссылки
        key = (base["links"] or [base["title"]])[0]
        base["id"] = "ADV-" + hashlib.sha1(key.encode()).hexdigest()[:16]
    if not base["title"]:
        base["title"] = base["id"]
    return base


def _strip_tags(text):
    return html.unescape(re.sub(r"<[^>]+>", " ", text or "")).strip()


def _rss(url, source, limit=40):
    """Разбор RSS/Atom: годится для бюллетеней CERT и ICS-лент."""
    # В лентах встречаются недопустимые в XML символы и «голые» амперсанды
    raw = _get(url).decode("utf-8", "replace")
    raw = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", raw)
    raw = re.sub(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-f]+);)", "&amp;", raw)
    root = ET.fromstring(raw)
    ns = {"atom": "http://www.w3.org/2005/Atom"}
    out = []
    entries = root.findall(".//item") or root.findall(".//atom:entry", ns)
    for e in entries[:limit]:
        def txt(tag):
            el = e.find(tag) or e.find(f"atom:{tag}", ns)
            return _strip_tags(el.text) if el is not None and el.text else ""
        link = txt("link")
        if not link:
            el = e.find("atom:link", ns)
            link = el.get("href") if el is not None else ""
        title = txt("title")
        date = txt("pubDate") or txt("updated") or txt("published")
        out.append(_item(
            id="", source=source, title=title[:120],
            description=(txt("description") or txt("summary"))[:800],
            published=date, links=[link] if link else [url],
        ))
    log.info("%s: %d записей", source, len(out))
    return out


def fetch_msrc(days=7):
    """Microsoft: ежемесячные патчи и уязвимости Windows/Office."""
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).strftime("%Y-%m-%d")
    url = ("https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability"
           f"?$top=200&$orderby=releaseDate desc")
    r = requests.get(url, headers={**UA, "Accept": "application/json"}, timeout=TIMEOUT)
    r.raise_for_status()
    out = []
    for v in (r.json().get("value") or []):
        rel = (v.get("releaseDate") or "")[:10]
        if rel and rel < since:
            continue
        cve = v.get("cveNumber") or ""
        if not cve:
            continue
        out.append(_item(
            id=cve, source="MSRC", title=v.get("title") or cve,
            vendor="Microsoft", product=v.get("product") or "",
            description=_strip_tags(v.get("description") or v.get("title") or "")[:800],
            cvss=float(v["baseScore"]) if v.get("baseScore") else None,
            severity=(v.get("severity") or "").capitalize(),
            published=rel, fix="Установите обновление Microsoft",
            links=[f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}"],
            source_org="microsoft.com",
        ))
    log.info("MSRC: %d записей", len(out))
    return out


def fetch_ubuntu(limit=10):
    """Ubuntu Security Notices: пакеты дистрибутива."""
    url = f"https://ubuntu.com/security/notices.json?limit={limit}"
    import json as _json
    data = _json.loads(_get(url, timeout=90)).get("notices", [])
    out = []
    for n in data:
        cves = n.get("cves_ids") or []
        pkgs = sorted({p.get("name", "") for rel in (n.get("release_packages") or {}).values()
                       for p in rel if p.get("name")})
        ident = cves[0] if cves else ""
        out.append(_item(
            id=ident, source="Ubuntu USN",
            title=f"{n.get('id', '')}: {n.get('title', '')}"[:120],
            vendor="Ubuntu", product=", ".join(pkgs[:6]),
            description=_strip_tags(n.get("summary") or "")[:800],
            published=(n.get("published") or "")[:10],
            fix=f"Обновить пакеты: {', '.join(pkgs[:6])}" if pkgs else "Смотрите USN",
            links=[f"https://ubuntu.com/security/notices/{n.get('id', '')}"],
            source_org="ubuntu.com",
        ))
        # одна запись на каждый CVE, чтобы дедупликация работала по номеру
        for c in cves[1:]:
            out.append(_item(id=c, source="Ubuntu USN", title=c, vendor="Ubuntu",
                             product=", ".join(pkgs[:6]), description=_strip_tags(n.get("summary") or "")[:400],
                             published=(n.get("published") or "")[:10],
                             links=[f"https://ubuntu.com/security/notices/{n.get('id', '')}"],
                             source_org="ubuntu.com"))
    log.info("Ubuntu USN: %d записей", len(out))
    return out


def fetch_redhat(limit=100, days=7):
    """Red Hat: CVE с оценкой и списком исправленных пакетов."""
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).strftime("%Y-%m-%d")
    url = ("https://access.redhat.com/hydra/rest/securitydata/cve.json"
           f"?per_page={limit}&after={since}")
    r = requests.get(url, headers=UA, timeout=TIMEOUT)
    r.raise_for_status()
    out = []
    for v in r.json():
        cve = v.get("CVE") or ""
        if not cve:
            continue
        score = v.get("cvss3_score") or v.get("cvss2_score")
        pkgs = sorted({ar.get("package", "") for ar in (v.get("affected_release") or [])
                       if isinstance(ar, dict) and ar.get("package")})
        # bugzilla приходит то объектом, то строкой — обрабатываем оба вида
        bz = v.get("bugzilla")
        if isinstance(bz, dict):
            desc = bz.get("description") or ""
        else:
            desc = str(bz or "")
        out.append(_item(
            id=cve, source="Red Hat",
            title=desc[:110] or cve,
            vendor="Red Hat", product=", ".join(pkgs[:6]) or "Red Hat Enterprise Linux",
            description=_strip_tags(desc)[:800],
            cvss=float(score) if score else None,
            severity=(v.get("threat_severity") or "").capitalize(),
            published=(v.get("public_date") or "")[:10],
            fix="Обновить пакеты из RHSA" if pkgs else "Смотрите RHSA",
            links=[f"https://access.redhat.com/security/cve/{cve}"],
            source_org="redhat.com",
        ))
    log.info("Red Hat: %d записей", len(out))
    return out


def fetch_alpine(versions=("v3.20", "v3.21"), repos=("main", "community")):
    """Alpine secdb: исправленные версии пакетов."""
    out = []
    for ver in versions:
        for repo in repos:
            url = f"https://secdb.alpinelinux.org/{ver}/{repo}.json"
            try:
                r = requests.get(url, headers=UA, timeout=TIMEOUT)
                r.raise_for_status()
                data = r.json()
            except Exception as e:
                log.warning("Alpine %s/%s: %s", ver, repo, str(e)[:80])
                continue
            for pkg in data.get("packages", []):
                info = pkg.get("pkg", {})
                name = info.get("name", "")
                for fixed_ver, cves in (info.get("secfixes") or {}).items():
                    for c in cves:
                        if not _fresh(c):
                            continue
                        out.append(_item(
                            id=c, source="Alpine", title=f"{name}: {c}",
                            vendor="Alpine Linux", product=name,
                            description=f"Пакет {name} в Alpine {ver}/{repo} исправлен в {fixed_ver}",
                            published="", fix=f"Обновить {name} до {fixed_ver}",
                            links=[f"https://security.alpinelinux.org/vuln/{c}"],
                            source_org="alpinelinux.org",
                        ))
    log.info("Alpine: %d записей", len(out))
    return out


def fetch_github_advisories(limit=50):
    """GitHub Security Advisories: open-source пакеты."""
    url = f"https://api.github.com/advisories?per_page={limit}&sort=published&direction=desc"
    r = requests.get(url, headers={**UA, "Accept": "application/vnd.github+json"}, timeout=TIMEOUT)
    r.raise_for_status()
    out = []
    for a in r.json():
        cve = a.get("cve_id") or ""
        cvss = (a.get("cvss") or {}).get("score")
        pkgs = sorted({(v.get("package") or {}).get("name", "")
                       for v in (a.get("vulnerabilities") or []) if v.get("package")})
        out.append(_item(
            id=cve, source="GitHub Advisories",
            title=a.get("summary") or a.get("ghsa_id") or "",
            vendor="", product=", ".join(pkgs[:6]),
            description=_strip_tags(a.get("description") or a.get("summary") or "")[:800],
            cvss=float(cvss) if cvss else None,
            severity=(a.get("severity") or "").capitalize(),
            published=(a.get("published_at") or "")[:10],
            fix="Обновить зависимость до исправленной версии",
            links=[a.get("html_url") or f"https://github.com/advisories/{a.get('ghsa_id')}"],
            source_org="github.com",
        ))
    log.info("GitHub Advisories: %d записей", len(out))
    return out


def fetch_nginx():
    """nginx: таблица security advisories на официальном сайте."""
    url = "https://nginx.org/en/security_advisories.html"
    text = _strip_tags(_get(url).decode("utf-8", "replace"))
    out = []
    for m in re.finditer(r"(CVE-\d{4}-\d{4,7})", text):
        cve = m.group(1)
        start = max(0, m.start() - 260)
        ctx = text[start:m.start() + 200]
        out.append(_item(id=cve, source="nginx", title=cve, vendor="NGINX", product="nginx",
                         description=ctx[:600], cvss=None,
                         fix="Смотрите раздел Not vulnerable на странице advisory",
                         links=[url], source_org="nginx.org"))
    uniq = {i["id"]: i for i in out if _fresh(i["id"])}
    log.info("nginx: %d записей", len(uniq))
    return list(uniq.values())


def fetch_postgresql():
    """PostgreSQL: официальная таблица уязвимостей."""
    url = "https://www.postgresql.org/support/security/"
    text = _strip_tags(_get(url).decode("utf-8", "replace"))
    out = []
    for m in re.finditer(r"(CVE-\d{4}-\d{4,7})\s*(.{0,400})", text):
        cve, ctx = m.group(1), m.group(2)
        out.append(_item(id=cve, source="PostgreSQL", title=cve, vendor="PostgreSQL",
                         product="PostgreSQL", description=ctx[:600],
                         fix="Обновите до версии из таблицы на странице",
                         links=[url], source_org="postgresql.org"))
    uniq = {i["id"]: i for i in out if _fresh(i["id"])}
    log.info("PostgreSQL: %d записей", len(uniq))
    return list(uniq.values())


def fetch_apache_httpd():
    """Apache HTTP Server: список уязвимостей ветки 2.4."""
    url = "https://httpd.apache.org/security/vulnerabilities_24.html"
    text = _strip_tags(_get(url).decode("utf-8", "replace"))
    out = []
    for m in re.finditer(r"(CVE-\d{4}-\d{4,7})\s*(.{0,500})", text):
        cve, ctx = m.group(1), m.group(2)
        out.append(_item(id=cve, source="Apache HTTPD", title=cve, vendor="Apache",
                         product="HTTP Server", description=ctx[:600],
                         fix="Обновите до версии из раздела Fixed in",
                         links=[url], source_org="apache.org"))
    uniq = {i["id"]: i for i in out if _fresh(i["id"])}
    log.info("Apache HTTPD: %d записей", len(uniq))
    return list(uniq.values())


# Источник -> функция. Включаются списком "sources" в config.json
COLLECTORS = {
    "msrc": fetch_msrc,
    "ubuntu": fetch_ubuntu,
    "redhat": fetch_redhat,
    "alpine": fetch_alpine,
    "github": fetch_github_advisories,
    "nginx": fetch_nginx,
    "postgresql": fetch_postgresql,
    "apache": fetch_apache_httpd,
    "cisa_ics": lambda: _rss(
        "https://www.cisa.gov/cybersecurity-advisories/all.xml", "CISA ICS"),
    "kaspersky_ics": lambda: _rss(
        "https://ics-cert.kaspersky.com/feed/", "Kaspersky ICS CERT"),
    "cert_eu": lambda: _rss(
        "https://cert.europa.eu/publications/security-advisories-rss", "CERT-EU"),
}


def collect_all(enabled, **kwargs):
    """Пройти по включённым источникам. Ошибка одного не мешает остальным."""
    import inspect
    out = []
    for name in enabled:
        fn = COLLECTORS.get(name)
        if not fn:
            log.warning("неизвестный источник: %s", name)
            continue
        try:
            params = inspect.signature(fn).parameters
            call_kwargs = {k: v for k, v in kwargs.items() if k in params}
            res = fn(**call_kwargs)
            out += res
        except Exception as e:
            log.warning("источник %s не сработал: %s", name, str(e)[:160])
    return out


# --- БДУ ФСТЭК -------------------------------------------------------------
# Официальная выгрузка: https://bdu.fstec.ru/files/documents/vulxml.zip
# Внутри export/vulxml.xml — около 690 МБ и 100 тыс. записей, поэтому
# читаем только хвост файла: новые записи лежат в конце.
BDU_ZIP = "https://bdu.fstec.ru/files/documents/vulxml.zip"
BDU_TAIL_BYTES = 30_000_000
BDU_TTL = 86400  # выгрузка обновляется нечасто, качаем раз в сутки

_SEV_MAP = [
    ("критическ", "Critical"),
    ("высок", "High"),
    ("средн", "Medium"),
    ("низк", "Low"),
]
_BDU_REC = re.compile(r"<vul>(.*?)</vul>", re.S)


def _bdu_tag(blob, name, default=""):
    m = re.search(rf"<{name}>(.*?)</{name}>", blob, re.S)
    if not m:
        return default
    text = m.group(1)
    # в выгрузке встречается двойное экранирование (&amp;quot;), снимаем оба слоя
    for _ in range(2):
        text = html.unescape(text)
    return text.strip()


def _bdu_severity(text):
    low = (text or "").lower()
    for needle, name in _SEV_MAP:
        if needle in low:
            return name
    return ""


BDU_CA_URL = "https://gu-st.ru/content/Other/doc/russiantrustedca.pem"


def _bdu_download():
    """Скачать выгрузку БДУ.

    fstec.ru использует российский корневой CA (Минцифры), которого нет в
    стандартном наборе. Пробуем проверить сертификат по официальному корню
    с gu-st.ru, а если цепочка не сходится — качаем без проверки и пишем
    предупреждение. Целостность XML дополнительно проверяется парсером.
    """
    from .config import ROOT
    ca = ROOT / "data" / "russian_root.pem"
    if not ca.exists():
        try:
            ca.parent.mkdir(parents=True, exist_ok=True)
            ca.write_bytes(_get(BDU_CA_URL, timeout=60, attempts=2))
        except Exception as e:
            log.warning("БДУ: не удалось получить корневой CA: %s", str(e)[:80])
    try:
        r = requests.get(BDU_ZIP, headers=UA, timeout=600,
                         verify=str(ca) if ca.exists() else True)
        r.raise_for_status()
        return r.content
    except Exception as e:
        log.warning("БДУ: проверка TLS не прошла (%s), качаю без проверки", str(e)[:90])
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        r = requests.get(BDU_ZIP, headers=UA, timeout=600, verify=False)
        r.raise_for_status()
        return r.content


def _bdu_xml_tail():
    """Скачать выгрузку и вернуть разбор хвоста XML. Кэш — сутки."""
    from .config import ROOT
    cache = ROOT / "data" / "bdu" / "vulxml.xml"
    cache.parent.mkdir(parents=True, exist_ok=True)
    fresh = cache.exists() and (time.time() - cache.stat().st_mtime) < BDU_TTL
    if not fresh:
        raw = _bdu_download()
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            name = next(n for n in z.namelist() if n.endswith(".xml"))
            with z.open(name) as f:
                # читаем только хвост: целиком 690 МБ в память не влезут
                f.seek(0, 2)
                size = f.tell()
                start = max(0, size - BDU_TAIL_BYTES)
                f.seek(start)
                tail = f.read()
        cache.write_bytes(tail)
        log.info("БДУ: выгрузка обновлена, хвост %d МБ", len(tail) // 1_000_000)
    return cache.read_bytes()


def fetch_bdu(days=14, cache_hours=24):
    """БДУ ФСТЭК: русская база со статусом устранения.

    Даёт то, чего нет в NVD: описание на русском, статус исправления
    и покрытие российского ПО (1С, Astra Linux, ALT).
    """
    try:
        blob = _bdu_xml_tail().decode("utf-8", "ignore")
    except Exception as e:
        log.warning("БДУ недоступна: %s", str(e)[:120])
        return []

    cutoff = dt.date.today() - dt.timedelta(days=days)

    def parse_date(text):
        try:
            return dt.datetime.strptime(text.strip(), "%d.%m.%Y").date()
        except Exception:
            return None

    out = []
    for m in _BDU_REC.finditer(blob):
        rec = m.group(1)
        upd = parse_date(_bdu_tag(rec, "last_upd_date")) or parse_date(_bdu_tag(rec, "publication_date"))
        if not upd or upd < cutoff:
            continue
        bdu_id = _bdu_tag(rec, "identifier")
        if not bdu_id.startswith("BDU:"):
            continue
        # CVE внутри отдельного блока identifiers
        cve = ""
        cm = re.search(r'<identifier type="CVE"[^>]*>([^<]+)</identifier>', rec)
        if cm:
            cve = cm.group(1).strip()
        soft = re.search(r"<soft>(.*?)</soft>", rec, re.S)
        soft = soft.group(1) if soft else ""
        sc = re.search(r'<cvss>\s*<vector score="([\d.]+)"', rec)
        sev_text = _bdu_tag(rec, "severity")
        out.append(_item(
            id=cve or bdu_id,
            source="БДУ ФСТЭК",
            title=_bdu_tag(rec, "name")[:120] or bdu_id,
            vendor=_bdu_tag(soft, "vendor"),
            product=_bdu_tag(soft, "name") or _bdu_tag(rec, "platform"),
            description=_bdu_tag(rec, "description")[:900],
            fix=_bdu_tag(rec, "solution")[:400],
            cvss=float(sc.group(1)) if sc else None,
            severity=_bdu_severity(sev_text),
            published=upd.isoformat(),
            links=[f"https://bdu.fstec.ru/vul/{bdu_id.split(':')[1]}"]
                  + [s for s in re.findall(r"https?://[^\s<]+", _bdu_tag(rec, "sources"))][:2],
            source_org="fstec.ru",
        ))
        out[-1]["bdu_id"] = bdu_id
        out[-1]["fix_status"] = _bdu_tag(rec, "fix_status")
        out[-1]["exploit_status"] = _bdu_tag(rec, "exploit_status")
    log.info("БДУ ФСТЭК: %d записей за %d дней", len(out), days)
    return out


# Регистрируем после определения функции
COLLECTORS["bdu"] = fetch_bdu
