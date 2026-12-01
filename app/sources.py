"""Коллекторы источников: CISA KEV и NVD (CVE с CVSS)."""
import datetime as dt
import logging
import re
import time

import requests

log = logging.getLogger(__name__)

UA = {"User-Agent": "cve-digest/1.0"}
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _nvd_ts(d):
    return d.strftime("%Y-%m-%dT%H:%M:%S.000")


def fetch_kev(days):
    """Уязвимости, которые уже эксплуатируются (CISA KEV), добавленные за последние days дней."""
    r = requests.get(KEV_URL, headers=UA, timeout=60)
    r.raise_for_status()
    cutoff = (dt.date.today() - dt.timedelta(days=days)).isoformat()
    out = []
    for v in r.json().get("vulnerabilities", []):
        if v.get("dateAdded", "") < cutoff:
            continue
        cve = v["cveID"]
        out.append({
            "id": cve,
            "source": "CISA KEV",
            "kev": True,
            "title": v.get("vulnerabilityName") or cve,
            "vendor": v.get("vendorProject", ""),
            "product": v.get("product", ""),
            "description": v.get("shortDescription", ""),
            "fix": v.get("requiredAction", ""),
            "cvss": None,
            "severity": "",
            "published": v.get("dateAdded", ""),
            "links": [
                f"https://nvd.nist.gov/vuln/detail/{cve}",
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            ],
        })
    return out


def _cvss(metrics):
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        arr = metrics.get(key)
        if arr:
            d = arr[0]["cvssData"]
            return float(d["baseScore"]), d.get("baseSeverity", "")
    return None, ""


def _product_from_cpe(configurations):
    """Вендор и продукт из CPE. Иногда CPE нет, продукт обезличен или вместо имени UUID."""
    for cfg in configurations or []:
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                p = m.get("criteria", "").split(":")
                if len(p) <= 4:
                    continue
                vendor, product = p[3].replace("_", " "), p[4].replace("_", " ")
                if vendor in ("*", "-", "") or _UUID_RE.match(vendor):
                    vendor = ""
                if product in ("*", "-", "", "cve") or _UUID_RE.match(product):
                    product = ""
                if vendor or product:
                    return vendor, product
    return "", ""


# Домены агрегаторов и CERT: они публикуют чужие CVE, а не свои продукты
_AGGREGATORS = {
    "vuldb.com", "mitre.org", "nvd.nist.gov", "cve.org", "github.com",
    "patchstack.com", "wordfence.com", "huntr.dev", "wpscan.com", "cvedetails.com",
    "jpcert.or.jp", "cert.org", "fluidattacks.com", "talosintelligence.com",
    "rapid7.com", "zscaler.com", "qualys.com", "tenable.com", "wiz.io",
    "snyk.io", "mend.io", "checkmarx.com", "packetstormsecurity.com",
    "openwall.com", "seclists.org", "exploit-db.com", "zerodayinitiative.com",
}

# В CPE иногда попадает UUID вместо имени вендора — для фильтра это мусор
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)

# Продукт обычно назван в первом предложении описания одной из этих формул.
# Завершением служит конец строки, запятая, точка или служебное слово.
_END = r"(?:\s+up to|\s+before|\s+allows|\s+could|\s+that|,|\.|$)"
_VERBS = r"(?:identified|detected|found|discovered|determined|disclosed|reported)"
_PRODUCT_PATTERNS = [
    # Самое точное — «... in <Продукт> versions ...»: сначала отсекаем лишние слова
    re.compile(r"(?:^|\s)in ([A-Z][^,.]{2,60}?) versions? ", re.I),
    re.compile(r"vulnerability (?:was |has been )?" + _VERBS + r" in (.+?)" + _END, re.I),
    re.compile(r"(?:issue|flaw|weakness|problem) (?:was |has been )?" + _VERBS + r" in (.+?)" + _END, re.I),
    re.compile(r"vulnerability (?:exists |was found )?in (.+?)" + _END, re.I),
    re.compile(r"in the (.+?) (?:module|component|function|file|plugin|handler)", re.I),
    re.compile(r"(.+?) versions? [\w.]+ (?:through|to)", re.I),
    re.compile(r"(.+?) versions? (?:prior to|before|from|through|up to)", re.I),
    re.compile(r"(.+?) (?:contains|is vulnerable to|are vulnerable to)", re.I),
    re.compile(r"^In (.+?) (?:devices|appliances|products)", re.I),
]

# Особые случаи, где продукт очевиден из формулировки
_SPECIAL = [
    (re.compile(r"^In the Linux kernel", re.I), ("", "Linux kernel")),
    (re.compile(r"^In WordPress", re.I), ("WordPress", "")),
]

# Плагины и темы WordPress называют продукт в начале предложения
_WP_RE = re.compile(r"^The (.+?) (?:plugin|theme) for WordPress", re.I)

# Мусорные «продукты», которые ничего не значат для фильтрации
_PRODUCT_STOPWORDS = {"unknown", "some unknown processing", "the", "a", "an", "this", "it"}


def _vendor_from_source(src_id):
    """Вендор из домена источника: huawei.com -> Huawei. Агрегаторы пропускаем."""
    if not src_id or src_id.lower() in _AGGREGATORS:
        return ""
    label = src_id.split(".")[0].lower()
    if label in ("cve", "nvd", "www", "cna", "security", "cert") or _UUID_RE.match(label):
        return ""
    return label.capitalize()


def _guess_from_description(desc, src_id=""):
    """Запасной вариант, когда CPE ещё нет (NVD не разметил запись).

    Продукт берём из текста описания, вендора — из домена источника.
    Точность ниже, чем у CPE, но для фильтрации этого достаточно.
    """
    if not desc:
        return _vendor_from_source(src_id), ""
    for rx, pair in _SPECIAL:
        if rx.search(desc):
            return pair
    m = _WP_RE.match(desc)
    if m:
        return "WordPress", m.group(1).strip()[:60]
    # Ищем по всему описанию: обрезание по первой точке ломает совпадения,
    # когда название продукта стоит перед самой точкой.
    text = desc[:300]
    for rx in _PRODUCT_PATTERNS:
        m = rx.search(text)
        if not m:
            continue
        name = m.group(1).strip(" .,:;\"'")
        name = re.sub(r"^(?:the|a|an)\s+", "", name, flags=re.I)
        if len(name) < 2 or name.lower() in _PRODUCT_STOPWORDS:
            continue
        return _vendor_from_source(src_id), name[:60]
    return _vendor_from_source(src_id), ""


def fetch_nvd(hours, min_cvss, api_key=None):
    """CVE, опубликованные за последние hours часов, с CVSS >= min_cvss."""
    end = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    start = end - dt.timedelta(hours=hours)
    headers = dict(UA)
    if api_key:
        headers["apiKey"] = api_key
    delay = 0.8 if api_key else 6.5  # без ключа NVD режет частоту запросов

    out, idx = [], 0
    while True:
        params = {
            "pubStartDate": _nvd_ts(start),
            "pubEndDate": _nvd_ts(end),
            "startIndex": idx,
            "resultsPerPage": 2000,
        }
        r = requests.get(NVD_URL, params=params, headers=headers, timeout=120)
        r.raise_for_status()
        data = r.json()
        batch = data.get("vulnerabilities", [])
        for v in batch:
            c = v["cve"]
            cve_id = c["id"]
            score, sev = _cvss(c.get("metrics", {}))
            if score is None or score < min_cvss:
                continue
            desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            # sourceIdentifier выглядит как "cve@mitre.org" или "linux@kernel.org"
            src_id = (c.get("sourceIdentifier") or "").split("@")[-1]
            vendor, product = _product_from_cpe(c.get("configurations"))
            if not vendor and not product:
                # CPE ещё нет — вытаскиваем продукт из описания, вендора из домена
                vendor, product = _guess_from_description(desc, src_id)
            refs = [x["url"] for x in c.get("references", [])][:3]
            out.append({
                "id": cve_id,
                "source": "NVD",
                "kev": False,
                "title": product or cve_id,
                "vendor": vendor,
                "product": product,
                "source_org": src_id,
                "description": desc,
                "fix": "",
                "cvss": score,
                "severity": sev,
                "published": c.get("published", ""),
                "links": [f"https://nvd.nist.gov/vuln/detail/{cve_id}"] + refs,
            })
        idx += len(batch)
        if not batch or idx >= data.get("totalResults", 0):
            break
        time.sleep(delay)
    log.info("NVD: %d CVE с CVSS>=%s за %s ч", len(out), min_cvss, hours)
    return out
