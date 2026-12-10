#!/usr/bin/env python3
# KUMA -> IRIS connector
#
# Забирает алерты из Kaspersky KUMA (/api/v3/alerts) и заводит их в IRIS.
# Разбирает реальную структуру KUMA:
#   alert: {id, name, priority, tenantName, correlationRuleName, firstSeen, lastSeen, status,
#           events: [ {event: {Name, Priority, Technique, DeviceHostName, ...}} ] }
#
# Использование:
#   k_to_iris.py                     обычный прогон (создаёт алерты в IRIS)
#   k_to_iris.py --debug             разобрать и показать payload, ничего не отправляя
#   k_to_iris.py --debug --limit 3   только первые 3 алерта

import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

CONFIG_PATH = os.environ.get("KUMA_CONNECTOR_CONFIG", "/opt/iris/connectors/kuma/config.json")

# IRIS severity: 2=Info, 3=Low, 4=Medium, 5=High, 6=Critical
DEFAULT_PRIORITY_MAP = {"0": 2, "1": 3, "2": 4, "3": 5, "4": 6, "5": 6}
DEFAULT_SEVERITY_ID = 5


# ---------------------------------------------------------------- конфиг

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


def cfg_get(cfg, *path, default=None):
    node = cfg
    for part in path:
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return node


# ---------------------------------------------------------------- утилиты

def _lower_keys(d: dict) -> dict:
    return {str(k).lower(): v for k, v in d.items()} if isinstance(d, dict) else {}


def pick(d, *names, default=None):
    """Ищет значение по нескольким именам без учёта регистра."""
    if not isinstance(d, dict):
        return default
    low = _lower_keys(d)
    for name in names:
        v = low.get(name.lower())
        if v not in (None, "", [], {}):
            return v
    return default


def extract_events(details: dict) -> list:
    """Возвращает список сырых событий: details.events[].event (или уже event-объекты)."""
    if not isinstance(details, dict):
        return []
    raw = pick(details, "events", "Events", default=[]) or []
    out = []
    for item in raw:
        if isinstance(item, dict):
            inner = pick(item, "event", "Event")
            out.append(inner if isinstance(inner, dict) else item)
        elif isinstance(item, list):
            out.extend(x for x in item if isinstance(x, dict))
    if not out and pick(details, "devicehostname", "deviceproduct", "deviceeventclassid"):
        out.append(details)
    return out


def first_event(details: dict) -> dict:
    events = extract_events(details)
    return events[0] if events else {}


def as_int(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------- severity

SEVERITY_BY_NAME = {
    "info": 2, "informational": 2,
    "low": 3, "minor": 3,
    "medium": 4, "moderate": 4,
    "high": 5, "major": 5,
    "critical": 6, "severe": 6,
}


def severity_from(obj: dict, priority_map: dict, default: int) -> int:
    """priority KUMA: 0..5. Пробуем alert.priority, затем event.Priority,
    затем N.KL_CorrelationRulePriority."""
    if not isinstance(obj, dict):
        return default
    candidates = [
        pick(obj, "priority"),
        pick(obj, "severity"),
        pick(obj, "severityname"),
        pick(obj, "severityid"),
    ]
    nested = pick(obj, "n", "N")
    if isinstance(nested, dict):
        candidates.append(pick(nested, "kl_correlationrulepriority", "KL_CorrelationRulePriority"))

    for value in candidates:
        if value in (None, ""):
            continue
        if isinstance(value, dict):
            value = pick(value, "name", "id")
        code = as_int(value)
        if code is not None and str(code) in priority_map:
            return int(priority_map[str(code)])
        if isinstance(value, str):
            text = value.strip().lower()
            for name, sev in SEVERITY_BY_NAME.items():
                if name in text:
                    return sev
            if text.isdigit() and text in priority_map:
                return int(priority_map[text])
    return default


# ---------------------------------------------------------------- разбор алерта

def build_title(alert: dict, event: dict) -> str:
    name = pick(alert, "name", "title") or pick(event, "name") or "KUMA alert"
    rule = pick(alert, "correlationrulename") or pick(event, "correlationrulename")
    name = str(name).strip()
    if rule and str(rule).strip().lower() not in name.lower():
        return (name + " [" + str(rule) + "]")[:255]
    return name[:255]


def build_description(alert: dict, details: dict) -> str:
    events = extract_events(details) or extract_events(alert)
    ev = events[0] if events else {}

    lines = []
    rule = pick(alert, "correlationrulename") or pick(details, "correlationrulename") or pick(ev, "correlationrulename")
    tenant = pick(alert, "tenantname") or pick(details, "tenantname") or pick(ev, "tenantname")
    status = pick(alert, "status")
    priority = pick(alert, "priority")
    first_seen = pick(alert, "firstseen")
    last_seen = pick(alert, "lastseen")

    if rule:
        lines.append("Правило: " + str(rule))
    if tenant:
        lines.append("Тенант: " + str(tenant))
    if status:
        lines.append("Статус KUMA: " + str(status))
    if priority not in (None, ""):
        lines.append("Приоритет KUMA: " + str(priority))
    if first_seen:
        lines.append("Первое событие: " + str(first_seen))
    if last_seen:
        lines.append("Последнее событие: " + str(last_seen))

    if ev:
        lines.append("")
        lines.append("Событие:")
        fields = (
            ("Описание", "name"),
            ("Устройство", "deviceproduct"),
            ("Хост", "devicehostname"),
            ("Пользователь-источник", "sourceusername"),
            ("Пользователь-цель", "destinationusername"),
            ("Домен", "devicentdomain"),
            ("EventClassID", "deviceeventclassid"),
            ("Техника", "technique"),
            ("Операция", "devicecustomstring4"),
            ("Объект", "devicecustomstring6"),
        )
        for label, key in fields:
            val = pick(ev, key)
            if val not in (None, ""):
                lines.append("  " + label + ": " + str(val))
        base_count = pick(ev, "baseeventcount")
        if base_count not in (None, ""):
            lines.append("  Базовых событий: " + str(base_count))

    if len(events) > 1:
        lines.append("")
        lines.append("Всего событий в алерте: " + str(len(events)))
        for i, extra in enumerate(events[1:5], start=2):
            when = pick(extra, "timestamp", "starttime") or ""
            op = pick(extra, "devicecustomstring4") or ""
            lines.append(("  " + str(i) + ". " + str(when) + " " + str(op)).rstrip())

    return "\n".join(lines).strip() or "KUMA alert"


def build_context(alert: dict, details: dict, ui_url_template: str) -> dict:
    ev = first_event(details) or first_event(alert)
    ref = str(pick(alert, "id") or pick(details, "id") or "").strip()

    ctx = {}
    mapping = (
        ("Tenant", alert, "tenantname"),
        ("Rule", alert, "correlationrulename"),
        ("Host", ev, "devicehostname"),
        ("User", ev, "sourceusername"),
        ("Domain", ev, "devicentdomain"),
        ("Technique", ev, "technique"),
        ("EventClassID", ev, "deviceeventclassid"),
    )
    for label, src, key in mapping:
        val = pick(src, key)
        if val not in (None, ""):
            ctx[label] = str(val).strip()

    if ref and ui_url_template:
        ctx["KUMA Link"] = ui_url_template.format(id=ref)
    return ctx


def build_payload(alert: dict, details: dict, customer_id: int, ui_url_template: str,
                  priority_map: dict, default_severity: int) -> dict:
    ref = str(pick(alert, "id") or pick(details, "id") or "").strip()
    ev = first_event(details) or first_event(alert)

    severity = severity_from(alert, priority_map, default_severity)
    if severity == default_severity:
        severity = severity_from(ev, priority_map, default_severity)

    payload = {
        "alert_title": build_title(alert, ev),
        "alert_description": build_description(alert, details),
        "alert_source": "KUMA",
        "alert_source_ref": ref,
        "alert_severity_id": severity,
        "alert_status_id": 2,
        "alert_customer_id": customer_id,
    }
    ctx = build_context(alert, details, ui_url_template)
    if ctx:
        payload["alert_context"] = ctx
    return payload


# ---------------------------------------------------------------- KUMA / IRIS

class KumaClient:
    def __init__(self, base_url: str, token: str, verify: bool, timeout: int):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.verify = verify
        self.timeout = timeout
        self.session = requests.Session()
        self.session.trust_env = False

    def _headers(self):
        return {"Authorization": "Bearer " + self.token, "Content-Type": "application/json"}

    def fetch_alerts(self, lookback_hours: float, page_size: int = 100, max_pages: int = 50) -> list:
        since = (datetime.now(timezone.utc) - timedelta(hours=lookback_hours)).isoformat().replace("+00:00", "Z")
        alerts = []
        for page in range(1, max_pages + 1):
            params = {"status": "new", "from": since, "page": page, "size": page_size}
            resp = self.session.get(self.base_url + "/api/v3/alerts", headers=self._headers(),
                                    params=params, verify=self.verify, timeout=self.timeout)
            resp.raise_for_status()
            data = resp.json()
            items = data if isinstance(data, list) else (
                data.get("items") or data.get("alerts") or data.get("data") or [])
            if not items:
                break
            alerts.extend(items)
            if len(items) < page_size:
                break
        return alerts

    def fetch_alert_details(self, alert_id: str) -> dict:
        resp = self.session.get(self.base_url + "/api/v3/alerts/id/" + str(alert_id),
                                headers=self._headers(), verify=self.verify, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()


class IrisClient:
    def __init__(self, base_url: str, api_key: str, customer_id: int, verify: bool, timeout: int):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.customer_id = customer_id
        self.verify = verify
        self.timeout = timeout
        self.session = requests.Session()
        self.session.trust_env = False

    def create_alert(self, payload: dict) -> dict:
        headers = {"Authorization": "Bearer " + self.api_key, "Content-Type": "application/json"}
        url = self.base_url + "/api/v2/alerts?cid=" + str(self.customer_id)
        r = self.session.post(url, headers=headers,
                              data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                              verify=self.verify, timeout=self.timeout)
        if r.status_code not in (200, 201, 202):
            raise requests.HTTPError("HTTP " + str(r.status_code) + ": " + r.text[:500], response=r)
        return r.json()


def load_sent(path):
    if not path or not os.path.exists(path):
        return set()
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return {str(x) for x in data} if isinstance(data, list) else set()
    except (json.JSONDecodeError, OSError) as e:
        print("[WARN] не прочитан " + str(path) + ": " + repr(e), file=sys.stderr)
        return set()


def save_sent(path, sent):
    if not path:
        return
    tmp = path + ".tmp"
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(sorted(sent), f, indent=2)
        os.replace(tmp, path)
    except OSError as e:
        print("[ERROR] не сохранён " + str(path) + ": " + repr(e), file=sys.stderr)


# ---------------------------------------------------------------- main

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="k_to_iris")
    parser.add_argument("--debug", action="store_true", help="разобрать и показать payload, ничего не отправляя")
    parser.add_argument("--debug-severity", action="store_true", help="показать только вычисленный severity")
    parser.add_argument("--limit", type=int, default=0, help="ограничить число алертов (0 = все)")
    args = parser.parse_args(argv)

    cfg = load_config()
    kuma_base = cfg_get(cfg, "kuma", "base_url")
    kuma_token = cfg_get(cfg, "kuma", "token")
    iris_base = cfg_get(cfg, "iris", "base_url")
    iris_key = cfg_get(cfg, "iris", "api_key")
    customer_id = int(cfg_get(cfg, "iris", "customer_id", default=1))
    state_file = cfg_get(cfg, "state_file", default="/var/lib/kuma-to-iris/sent_alerts.json")
    lookback = float(cfg_get(cfg, "lookback_hours", default=1))
    verify = bool(cfg_get(cfg, "verify_ssl", default=False))
    timeout = int(cfg_get(cfg, "http_timeout", default=30))
    ui_template = cfg_get(cfg, "kuma", "ui_url_template", default="")
    priority_map = cfg_get(cfg, "kuma", "priority_map", default=DEFAULT_PRIORITY_MAP) or DEFAULT_PRIORITY_MAP
    default_severity = int(cfg_get(cfg, "kuma", "default_severity_id", default=DEFAULT_SEVERITY_ID))

    missing = [n for n, v in (("kuma.base_url", kuma_base), ("kuma.token", kuma_token),
                              ("iris.base_url", iris_base), ("iris.api_key", iris_key)) if not v]
    if missing:
        print("[CONFIG] не заданы: " + ", ".join(missing), file=sys.stderr)
        return 2

    kuma = KumaClient(kuma_base, kuma_token, verify, timeout)
    iris = IrisClient(iris_base, iris_key, customer_id, verify, timeout)
    sent = load_sent(state_file)

    try:
        alerts = kuma.fetch_alerts(lookback)
    except Exception as e:
        print("[KUMA] ошибка запроса списка: " + repr(e), file=sys.stderr)
        return 1

    if args.limit:
        alerts = alerts[:args.limit]

    print("[INIT] кэш: " + str(len(sent)) + ", алертов из KUMA: " + str(len(alerts)))

    ok = skipped = failed = 0
    for alert in alerts:
        ref = str(pick(alert, "id") or "").strip()
        if not ref:
            failed += 1
            continue

        details = alert
        try:
            detailed = kuma.fetch_alert_details(ref)
            if isinstance(detailed, dict) and detailed:
                details = detailed
        except Exception as e:
            print("[KUMA] детали " + ref + " недоступны: " + repr(e), file=sys.stderr)

        payload = build_payload(alert, details, customer_id, ui_template, priority_map, default_severity)

        if args.debug or args.debug_severity:
            ev = first_event(details) or first_event(alert)
            print("[DEBUG] " + ref)
            print("  title       : " + payload["alert_title"])
            print("  severity_id : " + str(payload["alert_severity_id"]))
            print("  alert.priority=" + str(pick(alert, "priority")) +
                  " event.Priority=" + str(pick(ev, "priority")) +
                  " N=" + str(pick(ev, "n", "N")))
            if args.debug:
                print("  context     : " + json.dumps(payload.get("alert_context", {}), ensure_ascii=False))
                print("  description :")
                for line in payload["alert_description"].splitlines():
                    print("    " + line)
            continue

        if ref in sent:
            skipped += 1
            continue

        payload["alert_source_content"] = json.dumps(details, ensure_ascii=False, indent=2)
        try:
            body = iris.create_alert(payload)
            iris_id = body.get("alert_id") or body.get("id") or (body.get("data") or {}).get("alert_id")
            print("[IRIS] OK " + ref + " sev=" + str(payload["alert_severity_id"]) + " -> #" + str(iris_id))
            sent.add(ref)
            save_sent(state_file, sent)
            ok += 1
        except Exception as e:
            print("[IRIS] ошибка " + ref + ": " + repr(e), file=sys.stderr)
            failed += 1

    if args.debug or args.debug_severity:
        return 0

    print("[IRIS] итог: успешно=" + str(ok) + ", пропущено=" + str(skipped) + ", ошибок=" + str(failed))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
