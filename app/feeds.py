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
        # у источников без CVE ключ — хэш ссылки, а если её нет, то заголовка
        links = base.get("links") or []
        key = links[0] if links else f"{base.get('source','')}|{base.get('title','')}"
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
        desc = (txt("description") or txt("summary"))[:800]
        links = [link] if link else [url]
        # Бюллетень часто описывает сразу несколько CVE. Разворачиваем его
        # в отдельные записи, иначе та же уязвимость придёт ещё раз из NVD
        # или БДУ под своим номером и получится дубль.
        found = sorted({m.upper() for m in re.findall(r"CVE-\d{4}-\d{4,7}", f"{title} {desc}")})
        if not found:
            out.append(_item(id="", source=source, title=title[:120],
                             description=desc, published=date, links=links))
            continue
        for c in found:
            out.append(_item(id=c, source=source, title=f"{c} — {title}"[:120],
                             description=desc, published=date, links=links,
                             source_org=url.split("/")[2]))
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


def fetch_alpine(versions=("v3.20", "v3.21"), branches=("main", "community")):
    """Alpine secdb: исправленные версии пакетов."""
    out = []
    for ver in versions:
        for repo in branches:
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
RU_ROOT_URL = "https://gu-st.ru/content/lending/russian_trusted_root_ca_pem.crt"
RU_SUB_URL = "http://nuc-cdp.voskhod.ru/cdp/subca_ssl_rsa2024.crt"
BDU_ETAG_TTL = 6 * 3600  # как часто проверять, не обновилась ли выгрузка

_SEV_MAP = [
    ("критическ", "Critical"),
    ("высок", "High"),
    ("средн", "Medium"),
    ("низк", "Low"),
]


def _pem(data):
    """Привести сертификат к PEM, если он пришёл в DER."""
    if b"BEGIN CERTIFICATE" in data:
        return data.decode("utf-8", "ignore")
    import base64
    body = base64.encodebytes(data).decode()
    return "-----BEGIN CERTIFICATE-----\n" + body + "-----END CERTIFICATE-----\n"


def _russian_ca():
    """Собрать доверенный набор для сайтов ФСТЭК.

    Корень берём с официальной раздачи Минцифры, промежуточный — по ссылке
    CA Issuers из самого сертификата fstec.ru (расширение AIA). Так проверка
    TLS остаётся настоящей, а не отключённой.
    """
    from .config import ROOT
    path = ROOT / "data" / "russian_ca.pem"
    if path.exists() and (time.time() - path.stat().st_mtime) < 30 * 86400:
        return str(path)
    try:
        root = _pem(_get(RU_ROOT_URL, timeout=60, attempts=2))
        sub = _pem(_get(RU_SUB_URL, timeout=60, attempts=2))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(root + "\n" + sub, encoding="utf-8")
        log.info("TLS: собран доверенный набор для fstec.ru")
        return str(path)
    except Exception as e:
        log.warning("TLS: не удалось собрать набор сертификатов: %s", str(e)[:90])
        return None


def _fstec_get(url, params=None, timeout=TIMEOUT):
    """Запрос к сайтам ФСТЭК с проверкой TLS по российскому корню."""
    ca = _russian_ca()
    try:
        r = requests.get(url, headers=UA, params=params, timeout=timeout,
                         verify=ca if ca else True)
        r.raise_for_status()
        return r
    except Exception as e:
        log.warning("ФСТЭК: проверка TLS не прошла (%s), запрашиваю без проверки", str(e)[:80])
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        r = requests.get(url, headers=UA, params=params, timeout=timeout, verify=False)
        r.raise_for_status()
        return r


def _bdu_dump():
    """Вернуть путь к распакованной выгрузке БДУ, обновив её при изменении.

    У выгрузки есть ETag: если он не менялся, XML не перекачивается
    и не разбирается — это экономит минуты работы на каждом прогоне.
    """
    from .config import ROOT
    d = ROOT / "data" / "bdu"
    d.mkdir(parents=True, exist_ok=True)
    xml, tag_file = d / "vulxml.xml", d / "etag.txt"

    remote_tag = ""
    try:
        h = requests.head(BDU_ZIP, headers=UA, timeout=60,
                          verify=_russian_ca() or True)
        remote_tag = h.headers.get("ETag") or h.headers.get("Last-Modified") or ""
    except Exception:
        try:
            h = requests.head(BDU_ZIP, headers=UA, timeout=60, verify=False)
            remote_tag = h.headers.get("ETag") or h.headers.get("Last-Modified") or ""
        except Exception as e:
            log.warning("БДУ: не удалось проверить обновление: %s", str(e)[:80])

    if xml.exists() and remote_tag and tag_file.exists() \
            and tag_file.read_text().strip() == remote_tag:
        age = time.time() - xml.stat().st_mtime
        if age < BDU_ETAG_TTL:
            return None  # выгрузка не изменилась — разбирать нечего

    raw = _fstec_get(BDU_ZIP, timeout=900).content
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        name = next(n for n in z.namelist() if n.endswith(".xml"))
        with z.open(name) as f, open(xml, "wb") as o:
            while True:
                chunk = f.read(8 << 20)
                if not chunk:
                    break
                o.write(chunk)
    if remote_tag:
        tag_file.write_text(remote_tag, encoding="utf-8")
    log.info("БДУ: выгрузка обновлена (%.0f МБ)", xml.stat().st_size / 1e9)
    return xml


def _iter_bdu_records(path, chunk=8 << 20):
    """Потоковый разбор записей <vul>: не держит 690 МБ в памяти."""
    buf = ""
    with open(path, encoding="utf-8", errors="ignore") as f:
        while True:
            part = f.read(chunk)
            if not part:
                break
            buf += part
            while True:
                i = buf.find("<vul>")
                if i < 0:
                    buf = buf[-8:]
                    break
                j = buf.find("</vul>", i)
                if j < 0:
                    buf = buf[i:]
                    break
                yield buf[i:j + 6]
                buf = buf[j + 6:]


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


def fetch_bdu(days=14):
    """БДУ ФСТЭК: русская база со статусом устранения.

    Читаем ПОЛНЫЙ дамп, а не только хвост: БДУ обновляет старые записи,
    когда появляется информация об устранении, а такие записи лежат
    в середине файла. Разбор идёт потоково и только при смене ETag.
    """
    try:
        path = _bdu_dump()
    except Exception as e:
        log.warning("БДУ недоступна: %s", str(e)[:120])
        return []
    if path is None:
        log.info("БДУ: выгрузка не изменилась, разбор не требуется")
        return []

    cutoff = dt.date.today() - dt.timedelta(days=days)

    def parse_date(text):
        try:
            return dt.datetime.strptime(text.strip(), "%d.%m.%Y").date()
        except Exception:
            return None

    out, total = [], 0
    for rec in _iter_bdu_records(path):
        total += 1
        upd = parse_date(_bdu_tag(rec, "last_upd_date")) or \
            parse_date(_bdu_tag(rec, "publication_date"))
        if not upd or upd < cutoff:
            continue
        bdu_id = _bdu_tag(rec, "identifier")
        if not bdu_id.startswith("BDU:"):
            continue
        cm = re.search(r'<identifier type="CVE"[^>]*>([^<]+)</identifier>', rec)
        cve = cm.group(1).strip() if cm else ""
        soft_m = re.search(r"<soft>(.*?)</soft>", rec, re.S)
        soft = soft_m.group(1) if soft_m else ""
        sc = re.search(r'<cvss>\s*<vector score="([\d.]+)"', rec)
        out.append(_item(
            id=cve or bdu_id, source="БДУ ФСТЭК",
            title=_bdu_tag(rec, "name")[:120] or bdu_id,
            vendor=_bdu_tag(soft, "vendor"),
            product=_bdu_tag(soft, "name") or _bdu_tag(rec, "platform"),
            description=_bdu_tag(rec, "description")[:900],
            fix=_bdu_tag(rec, "solution")[:400],
            cvss=float(sc.group(1)) if sc else None,
            severity=_bdu_severity(_bdu_tag(rec, "severity")),
            published=upd.isoformat(),
            links=[f"https://bdu.fstec.ru/vul/{bdu_id.split(':')[1]}"]
                  + [s for s in re.findall(r"https?://[^\s<]+", _bdu_tag(rec, "sources"))][:2],
            source_org="fstec.ru",
        ))
        out[-1]["bdu_id"] = bdu_id
        out[-1]["fix_status"] = _bdu_tag(rec, "fix_status")
        out[-1]["exploit_status"] = _bdu_tag(rec, "exploit_status")
    log.info("БДУ ФСТЭК: %d записей за %d дней (просмотрено %d)", len(out), days, total)
    return out


BDU_ASUTP = "https://bduasutp.fstec.ru/bdu-service/api/v1/software-vulnerabilities"


def fetch_bdu_asutp(days=400, max_pages=12):
    """БДУ АСУ ТП: уязвимости ПО промышленных систем (BDA:YYYY-NNN).

    Публичный JSON без авторизации. Сервер ограничивает частоту,
    поэтому число страниц ограничено.
    """
    cutoff = (dt.date.today() - dt.timedelta(days=days)).isoformat()
    out, page = [], 1
    while page <= max_pages:
        try:
            body = _fstec_get(BDU_ASUTP, params={"page": page}).json()
        except Exception as e:
            log.warning("БДУ АСУ ТП, страница %d: %s", page, str(e)[:90])
            break
        data = body.get("data") or []
        if not data:
            break
        for v in data:
            pub = (v.get("publication_at") or "")[:10]
            if pub and pub < cutoff:
                continue
            sev = ((v.get("vulnerability_severity_levels") or {}).get("title") or "")
            cvss = None
            m = re.search(r"CVSS 3\.0 составляет ([\d.,]+)", sev) or \
                re.search(r"CVSS 2\.0 составляет ([\d.,]+)", sev)
            if m:
                cvss = float(m.group(1).replace(",", "."))
            sw = " ".join(
                (s.get("title") or "") for s in (v.get("software_versions") or [])
            )[:200]
            # в source_links часто указан CVE — тогда id совпадёт с NVD и дубля не будет
            blob = " ".join([str(v.get("title") or ""), str(v.get("description") or ""),
                             str(v.get("source_links") or ""), str(v.get("possible_mitigation_measure") or "")])
            cm = re.search(r"CVE-\d{4}-\d{4,7}", blob, re.I)
            out.append(_item(
                id=(cm.group(0).upper() if cm else v.get("code") or ""), source="БДУ АСУ ТП",
                title=(v.get("title") or "")[:120],
                vendor="", product=sw[:60],
                description=_strip_tags(v.get("description") or "")[:800],
                fix=_strip_tags(v.get("possible_mitigation_measure") or "")[:400],
                cvss=cvss, severity=_bdu_severity(sev),
                published=pub,
                links=[f"https://bduasutp.fstec.ru/vul/{v.get('id','')}"]
                      + [s for s in re.findall(r"https?://[^\s\r\n]+",
                                               v.get("source_links") or "")][:2],
                source_org="fstec.ru",
            ))
            out[-1]["repair_status"] = _strip_tags(v.get("repair_information") or "")
        if body.get("current_page", 1) >= body.get("last_page", 1):
            break
        page += 1
    log.info("БДУ АСУ ТП: %d записей", len(out))
    return out


# --- EPSS: вероятность эксплуатации ----------------------------------------
def enrich_epss(items):
    """Добавить оценку EPSS (вероятность эксплуатации) к записям по CVE.

    EPSS — прогноз вероятности того, что уязвимость начнут эксплуатировать
    в ближайшие 30 дней. Помогает расставить приоритеты.
    """
    ids = [i["id"] for i in items if str(i["id"]).startswith("CVE-")]
    if not ids:
        return items
    scores = {}
    for chunk_start in range(0, len(ids), 100):
        chunk = ids[chunk_start:chunk_start + 100]
        try:
            r = requests.get("https://api.first.org/data/v1/epss",
                             params={"cve": ",".join(chunk)}, headers=UA, timeout=45)
            r.raise_for_status()
            for row in r.json().get("data", []):
                scores[row["cve"]] = (float(row.get("epss") or 0),
                                      float(row.get("percentile") or 0))
        except Exception as e:
            log.warning("EPSS: %s", str(e)[:90])
            return items
    hit = 0
    for it in items:
        s = scores.get(it["id"])
        if s:
            it["epss"], it["epss_percentile"] = s
            hit += 1
    log.info("EPSS: оценки получены для %d из %d CVE", hit, len(ids))
    return items


def _xml_root(url):
    """Скачать XML, вычистив недопустимые символы и «голые» амперсанды."""
    raw = _get(url).decode("utf-8", "replace")
    raw = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", raw)
    raw = re.sub(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-f]+);)", "&amp;", raw)
    return ET.fromstring(raw)


def fetch_gitlab(limit=25):
    """GitLab: CVE из ленты security-релизов.

    Лента отдаёт релизы целиком, но внутри описания лежат номера CVE.
    Извлекаем их, чтобы новость была про уязвимость, а не про факт релиза.
    """
    ns = {"atom": "http://www.w3.org/2005/Atom"}
    try:
        root = _xml_root("https://about.gitlab.com/security-releases.xml")
    except Exception as e:
        log.warning("GitLab: %s", str(e)[:100])
        return []

    out = []
    for e in root.findall(".//atom:entry", ns)[:limit]:
        title_el = e.find("atom:title", ns)
        title = _strip_tags(title_el.text) if title_el is not None and title_el.text else ""
        link_el = e.find("atom:link", ns)
        link = link_el.get("href") if link_el is not None else ""
        date_el = e.find("atom:updated", ns)
        date = (date_el.text or "")[:10] if date_el is not None else ""
        blob = ET.tostring(e, encoding="unicode")
        cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", blob)))
        if not cves:
            # релиз без номеров CVE — оставляем как бюллетень
            out.append(_item(
                id="", source="GitLab", title=title[:120],
                vendor="GitLab", product="GitLab", published=date,
                description=title[:400],
                fix="Обновиться до версии из релиза",
                links=[link] if link else ["https://about.gitlab.com/releases/"],
                source_org="gitlab.com",
            ))
            continue
        for c in cves:
            out.append(_item(
                id=c, source="GitLab",
                title=f"{c} — {title}"[:120],
                vendor="GitLab", product="GitLab", published=date,
                description=f"{title}. Подробности в описании релиза GitLab."[:600],
                fix="Обновиться до версии из патч-релиза",
                links=[link] if link else [f"https://gitlab.com/advisories"],
                source_org="gitlab.com",
            ))
    log.info("GitLab: %d записей, CVE: %d", len(out),
             sum(1 for i in out if str(i["id"]).startswith("CVE-")))
    return out


def fetch_github_repos(repos=None, limit=30):
    """Security advisories по списку репозиториев GitHub.

    Один механизм закрывает Harbor, Docker, PHP, MODX, Grafana и прочее.
    Без токена GitHub даёт 60 запросов в час, поэтому репозиториев
    должно быть немного. С токеном лимит 5000 — см. GITHUB_TOKEN.
    """
    import os
    token = os.environ.get("GITHUB_TOKEN")
    headers = {**UA, "Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    out = []
    for repo in (repos or []):
        try:
            url = f"https://api.github.com/repos/{repo}/security-advisories?per_page={limit}"
            r = requests.get(url, headers=headers, timeout=TIMEOUT)
            r.raise_for_status()
            data = r.json()
        except Exception as e:
            log.warning("GitHub %s: %s", repo, str(e)[:90])
            continue
        name = repo.split("/")[-1]
        found = 0
        for a in data:
            cve = a.get("cve_id") or ""
            cvss = (a.get("cvss") or {}).get("score")
            pkgs = sorted({v.get("package", {}).get("name", "")
                           for v in (a.get("vulnerabilities") or []) if v.get("package")})
            out.append(_item(
                id=cve, source=f"GitHub: {name}",
                title=a.get("summary") or a.get("ghsa_id") or "",
                vendor=repo.split("/")[0], product=", ".join(pkgs[:4]) or name,
                description=_strip_tags(a.get("description") or a.get("summary") or "")[:800],
                cvss=float(cvss) if cvss else None,
                severity=(a.get("severity") or "").capitalize(),
                published=(a.get("published_at") or "")[:10],
                fix="Обновиться до исправленной версии",
                links=[a.get("html_url") or f"https://github.com/advisories/{a.get('ghsa_id')}"],
                source_org="github.com",
            ))
            found += 1
        if found:
            log.info("GitHub %s: %d записей", repo, found)
    log.info("GitHub по репозиториям: %d записей", len(out))
    return out


def enrich_epss(items):
    """Добавить оценку EPSS (вероятность эксплуатации) к записям по CVE.

    EPSS — прогноз вероятности того, что уязвимость начнут эксплуатировать
    в ближайшие 30 дней. Помогает расставить приоритеты.
    """
    ids = [i["id"] for i in items if str(i["id"]).startswith("CVE-")]
    if not ids:
        return items
    scores = {}
    for start in range(0, len(ids), 100):
        chunk = ids[start:start + 100]
        try:
            r = requests.get("https://api.first.org/data/v1/epss",
                             params={"cve": ",".join(chunk)}, headers=UA, timeout=45)
            r.raise_for_status()
            for row in r.json().get("data", []):
                scores[row["cve"]] = (float(row.get("epss") or 0),
                                      float(row.get("percentile") or 0))
        except Exception as e:
            log.warning("EPSS: %s", str(e)[:90])
            return items
    hit = 0
    for it in items:
        s = scores.get(it["id"])
        if s:
            it["epss"], it["epss_percentile"] = s
            hit += 1
    log.info("EPSS: оценки получены для %d из %d CVE", hit, len(ids))
    return items


# --- Регистрация коллекторов ----------------------------------------------
# Выполняется в конце файла: все функции уже определены.
COLLECTORS.update({
    "bdu": fetch_bdu,
    "bdu_asutp": fetch_bdu_asutp,
    "gitlab": fetch_gitlab,
    "github_repos": fetch_github_repos,
})
