#!/usr/bin/env python3
# KUMA -> IRIS connector
# Тянет алерты из Kaspersky KUMA и заводит их в IRIS как alerts.

import json
import os
import sys
from datetime import datetime, timedelta, timezone

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ============================ КОНФИГУРАЦИЯ ============================

CONFIG_PATH = os.environ.get("KUMA_CONNECTOR_CONFIG", "/opt/iris/connectors/kuma/config.json")


def load_config() -> dict:
    cfg = {}
    if os.path.exists(CONFIG_PATH):
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            cfg = json.load(f)

    env_map = {
        "KUMA_BASE_URL": ("kuma", "base_url"),
        "KUMA_TOKEN": ("kuma", "token"),
        "KUMA_UI_URL_TEMPLATE": ("kuma", "ui_url_template"),
        "IRIS_BASE_URL": ("iris", "base_url"),
        "IRIS_API_KEY": ("iris", "api_key"),
        "IRIS_CUSTOMER_ID": ("iris", "customer_id"),
        "STATE_FILE": ("state_file",),
        "LOOKBACK_HOURS": ("lookback_hours",),
    }
    for env_key, path in env_map.items():
        val = os.environ.get(env_key)
        if val is None:
            continue
        node = cfg
        for part in path[:-1]:
            node = node.setdefault(part, {})
        node[path[-1]] = val
    return cfg


def cfg_get(cfg: dict, *path, default=None):
    node = cfg
    for part in path:
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return node


# ============================ МАППИНГ СЕВЕРИТИ ============================
# IRIS severity ids (стандартные): 2=Info, 3=Low, 4=Medium, 5=High, 6=Critical
IRIS_DEFAULT_SEVERITY_ID = 4

# Текстовые названия KUMA -> IRIS
SEVERITY_BY_NAME = {
    "informational": 2, "info": 2, "information": 2,
    "low": 3, "minor": 3,
    "medium": 4, "moderate": 4, "warning": 4,
    "high": 5, "major": 5,
    "critical": 6, "severe": 6,
}
# Числовые коды: сначала трактуем как 1..5 (1=Low .. 5=Critical),
# 0 относим к Info. Если в вашей KUMA шкала 0..4 — поправьте этот словарь.
SEVERITY_BY_CODE = {
    "0": 2,   # info / informational
    "1": 3,   # low
    "2": 4,   # medium
    "3": 5,   # high
    "4": 6,   # critical
    "5": 6,   # critical (на случай шкалы 1..5)
}

SEVERITY_KEYS = (
    "Severity", "severity", "SeverityName", "severityName",
    "SeverityId", "severityId", "SeverityCode", "severityCode",
)


def _candidate_severity_values(obj, depth=0):
    """Рекурсивно достаёт значения полей северити из произвольного среза ответа KUMA."""
    if depth > 4 or obj is None:
        return
    if isinstance(obj, list):
        for item in obj[:5]:
            yield from _candidate_severity_values(item, depth + 1)
        return
    if not isinstance(obj, dict):
        return
    for key in SEVERITY_KEYS:
        if key in obj and obj[key] not in (None, "", [], {}):
            yield obj[key]
    for key in ("BaseFields", "baseFields", "Fields", "fields", "Alert", "alert"):
        if isinstance(obj.get(key), (dict, list)):
            yield from _candidate_severity_values(obj[key], depth + 1)


def normalize_severity(value):
    """Возвращает IRIS severity_id или None, если распознать не удалось."""
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, dict):
        for key in ("Name", "name", "Title", "title", "Value", "value", "Id", "id"):
            if value.get(key) not in (None, ""):
                return normalize_severity(value[key])
        return None
    if isinstance(value, (int, float)):
        return SEVERITY_BY_CODE.get(str(int(value)))
    text = str(value).strip().lower()
    if not text:
        return None
    if text in SEVERITY_BY_NAME:
        return SEVERITY_BY_NAME[text]
    if text.isdigit():
        return SEVERITY_BY_CODE.get(text)
    for name, sev_id in SEVERITY_BY_NAME.items():
        if name in text:
            return sev_id
    return None


def extract_severity_id(details: dict, alert: dict) -> int:
    """Северити берём из детального объекта алерта: в списке /api/v3/alerts его обычно нет."""
    for source in (details, alert):
        for value in _candidate_severity_values(source):
            sev = normalize_severity(value)
            if sev:
                return sev
    return IRIS_DEFAULT_SEVERITY_ID


# ============================ УТИЛИТЫ ============================

def load_sent_alerts(path: str) -> set:
    if not path or not os.path.exists(path):
        return set()
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, list):
            return {str(item) for item in data}
    except (json.JSONDecodeError, OSError) as e:
        print(f"[WARN] Не удалось прочитать {path}: {e}", file=sys.stderr)
    return set()


def save_sent_alerts(path: str, sent_set: set) -> None:
    if not path:
        return
    tmp = path + ".tmp"
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(sorted(sent_set), f, indent=2)
        os.replace(tmp, path)
    except OSError as e:
        print(f"[ERROR] Не удалось сохранить {path}: {e}", file=sys.stderr)


def build_session() -> requests.Session:
    s = requests.Session()
    s.trust_env = False
    return s


def pick(d, *keys, default=None):
    if not isinstance(d, dict):
        return default
    for k in keys:
        v = d.get(k)
        if v not in (None, "", [], {}):
            return v
    return default


# ============================ KUMA API ============================

class KumaClient:
    def __init__(self, base_url: str, token: str, verify: bool, timeout: int):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.verify = verify
        self.timeout = timeout
        self.session = build_session()

    def _headers(self):
        return {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"}

    def fetch_alerts(self, lookback_hours: float, page_size: int = 100, max_pages: int = 50) -> list:
        since = (datetime.now(timezone.utc) - timedelta(hours=lookback_hours)).isoformat().replace("+00:00", "Z")
        all_alerts = []
        for page in range(1, max_pages + 1):
            params = {"status": "new", "from": since, "page": page, "size": page_size}
            resp = self.session.get(f"{self.base_url}/api/v3/alerts", headers=self._headers(),
                                    params=params, verify=self.verify, timeout=self.timeout)
            resp.raise_for_status()
            data = resp.json()
            items = data if isinstance(data, list) else (
                data.get("items") or data.get("alerts") or data.get("data") or [])
            if not items:
                break
            all_alerts.extend(items)
            if len(items) < page_size:
                break
        return all_alerts

    def fetch_alert_details(self, alert_id: str) -> dict:
        resp = self.session.get(f"{self.base_url}/api/v3/alerts/id/{alert_id}",
                                headers=self._headers(), verify=self.verify, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()


# ============================ IRIS API ============================

class IrisClient:
    def __init__(self, base_url: str, api_key: str, customer_id: int, verify: bool, timeout: int):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.customer_id = customer_id
        self.verify = verify
        self.timeout = timeout
        self.session = build_session()

    def create_alert(self, payload: dict) -> dict:
        headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}
        url = f"{self.base_url}/api/v2/alerts?cid={self.customer_id}"
        r = self.session.post(url, headers=headers,
                              data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                              verify=self.verify, timeout=self.timeout)
        if r.status_code not in (200, 201, 202):
            raise requests.HTTPError(f"HTTP {r.status_code}: {r.text[:500]}", response=r)
        return r.json()


def build_payload(alert: dict, details: dict, customer_id: int, ui_url_template: str) -> dict:
    ref = str(pick(alert, "ID", "id", "AlertID", "alert_id", "Id", "uuid", default="")).strip()
    title = pick(details, "Name", "name", "Title", "title") or pick(alert, "Name", "name", default="KUMA Alert")
    description = pick(details, "Description", "description") or pick(alert, "Description", "description", default="")

    payload = {
        "alert_title": str(title)[:255],
        "alert_description": str(description),
        "alert_source": "KUMA",
        "alert_source_ref": ref,
        "alert_severity_id": extract_severity_id(details, alert),
        "alert_status_id": 2,
        "alert_customer_id": customer_id,
    }
    if ref and ui_url_template:
        payload["alert_context"] = {"KUMA Link": ui_url_template.format(id=ref)}
    return payload


def main(argv: list) -> int:
    cfg = load_config()
    debug = "--debug-severity" in argv

    kuma_base = cfg_get(cfg, "kuma", "base_url")
    kuma_token = cfg_get(cfg, "kuma", "token")
    iris_base = cfg_get(cfg, "iris", "base_url")
    iris_key = cfg_get(cfg, "iris", "api_key")
    customer_id = int(cfg_get(cfg, "iris", "customer_id", default=1))
    state_file = cfg_get(cfg, "state_file", default="/var/lib/kuma-to-iris/sent_alerts.json")
    lookback = float(cfg_get(cfg, "lookback_hours", default=1))
    verify = bool(cfg_get(cfg, "verify_ssl", default=False))
    timeout = int(cfg_get(cfg, "http_timeout", default=30))

    missing = [n for n, v in (("kuma.base_url", kuma_base), ("kuma.token", kuma_token),
                              ("iris.base_url", iris_base), ("iris.api_key", iris_key)) if not v]
    if missing:
        print(f"[CONFIG] Не заданы: {', '.join(missing)}", file=sys.stderr)
        return 2

    kuma = KumaClient(kuma_base, kuma_token, verify, timeout)
    iris = IrisClient(iris_base, iris_key, customer_id, verify, timeout)
    ui_template = cfg_get(cfg, "kuma", "ui_url_template", default="")
    sent = load_sent_alerts(state_file)

    print(f"[INIT] кэш: {len(sent)} алертов")

    try:
        alerts = kuma.fetch_alerts(lookback)
    except Exception as e:
        print(f"[KUMA] Ошибка запроса списка: {e!r}", file=sys.stderr)
        return 1

    if not alerts:
        print("Новых алертов в KUMA нет.")
        return 0

    ok = skipped = failed = 0
    for alert in alerts:
        ref = str(pick(alert, "ID", "id", "AlertID", "alert_id", "Id", "uuid", default="")).strip()
        if not ref:
            failed += 1
            continue
        if ref in sent:
            skipped += 1
            continue

        details = {}
        try:
            details = kuma.fetch_alert_details(ref) or {}
        except Exception as e:
            print(f"[KUMA] Детали {ref} недоступны: {e!r}", file=sys.stderr)

        if debug:
            sev_raw = list(_candidate_severity_values(details)) + list(_candidate_severity_values(alert))
            print(f"[DEBUG] {ref}: severity raw={sev_raw[:5]} -> id={extract_severity_id(details, alert)}")

        payload = build_payload(alert, details, customer_id, ui_template)
        payload["alert_source_content"] = json.dumps(details or alert, ensure_ascii=False, indent=2)

        try:
            body = iris.create_alert(payload)
            iris_id = body.get("alert_id") or body.get("id") or (body.get("data") or {}).get("alert_id")
            print(f"[IRIS] OK {ref} sev={payload['alert_severity_id']} -> #{iris_id}")
            sent.add(ref)
            save_sent_alerts(state_file, sent)
            ok += 1
        except Exception as e:
            print(f"[IRIS] Ошибка {ref}: {e!r}", file=sys.stderr)
            failed += 1

    print(f"[IRIS] Итог: успешно={ok}, пропущено={skipped}, ошибок={failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
