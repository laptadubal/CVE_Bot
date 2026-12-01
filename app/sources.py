"""Коллекторы источников: CISA KEV и NVD (CVE с CVSS)."""
import datetime as dt
import logging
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
    """Вендор и продукт из CPE. Иногда CPE нет или продукт обезличен."""
    for cfg in configurations or []:
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                p = m.get("criteria", "").split(":")
                if len(p) > 4 and p[4] not in ("*", "-", "", "cve"):
                    return p[3].replace("_", " "), p[4].replace("_", " ")
    return "", ""


def _guess_from_description(desc):
    """Запасной вариант: первое предложение описания обычно называет продукт."""
    if not desc:
        return "", ""
    head = desc.split(".")[0]
    for prefix in ("A vulnerability in ", "A vulnerability exists in ",
                   "An issue was discovered in ", "In the Linux kernel"):
        if head.startswith(prefix):
            name = head[len(prefix):].strip()
            return "", name[:60]
    return "", ""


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
            vendor, product = _product_from_cpe(c.get("configurations"))
            if not vendor and not product:
                vendor, product = _guess_from_description(desc)
            refs = [x["url"] for x in c.get("references", [])][:3]
            # sourceIdentifier выглядит как "cve@mitre.org" или "linux@kernel.org"
            src_id = (c.get("sourceIdentifier") or "").split("@")[-1]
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
