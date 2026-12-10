# KUMA -> IRIS connector

Тянет алерты из Kaspersky KUMA (`/api/v3/alerts`) и заводит их в IRIS как alerts.

## Как устроен алерт KUMA

Реальный ответ KUMA (сокращённо):

```json
{
  "id": "ec5c2009-...",
  "name": "[vbrr] Изменение GPO (31.8.10.12.2026)",
  "tenantName": "Main",
  "correlationRuleName": "[vbrr] Изменение GPO",
  "status": "new",
  "priority": 3,
  "firstSeen": "2026-12-10T05:31:19Z",
  "lastSeen": "2026-12-10T05:31:39Z",
  "events": [
    { "event": {
        "Name": "A directory service object was modified.",
        "Priority": 3,
        "Technique": "31.8.10.12.2026",
        "DeviceProduct": "KUMA",
        "DeviceEventClassID": "5136",
        "DeviceHostName": "hostname.my.domain.loc",
        "SourceUserName": "admin",
        "DeviceNtDomain": "domain",
        "DeviceCustomString4": "Value Added",
        "BaseEventCount": 1,
        "N": { "KL_CorrelationRulePriority": 3 }
    }}
  ]
}
```

Важные отличия от «наивного» разбора:

* приоритет лежит в `priority` (число), а не в `Severity`; в детальном событии ещё есть
  `Priority` и `N.KL_CorrelationRulePriority`;
* события — это `events[].event`, а не плоский список;
* `name` — уже готовая человекочитаемая строка, правило — в `correlationRuleName`.

## Что делает коннектор

1. `GET {base_url}/api/v3/alerts?status=new&from=<lookback>` (пагинация по 100).
2. На каждый алерт — `GET /api/v3/alerts/id/{id}` за деталями.
3. Заголовок: `name` + `[correlationRuleName]`, если правило ещё не входит в имя.
4. Severity: `priority` алерта → IRIS severity по таблице (ниже); если приоритета нет —
   берётся из первого события.
5. Описание: правило, тенант, статус, приоритет, первое/последнее событие, ключевые поля события
   (устройство, хост, пользователи, домен, EventClassID, техника, операция, объект, число базовых событий).
6. `alert_context`: Tenant, Rule, Host, User, Domain, Technique, EventClassID, ссылка в KUMA.
7. `alert_source_content` — полный JSON алерта.
8. Дедупликация по `id` в файле состояния, чтобы не создавать дубликаты.

## Маппинг приоритета

| KUMA priority | IRIS severity_id |
|---|---|
| 0 | 2 Info |
| 1 | 3 Low |
| 2 | 4 Medium |
| 3 | 5 High |
| 4 | 6 Critical |
| 5 | 6 Critical |

Если в вашей KUMA шкала другая — правится в `config.json`:

```json
"kuma": { "priority_map": { "0": 2, "1": 3, "2": 4, "3": 5, "4": 6 }, "default_severity_id": 5 }
```

## Установка

```bash
mkdir -p /opt/iris/connectors/kuma
cp k_to_iris.py config.example.json requirements.txt /opt/iris/connectors/kuma/
cp config.example.json /opt/iris/connectors/kuma/config.json
chmod 600 /opt/iris/connectors/kuma/config.json
python3 -m venv /opt/iris/connectors/kuma/.venv
/opt/iris/connectors/kuma/.venv/bin/pip install -r /opt/iris/connectors/kuma/requirements.txt
```

Проверка разбора без отправки в IRIS:

```bash
/opt/iris/connectors/kuma/.venv/bin/python /opt/iris/connectors/kuma/k_to_iris.py --debug --limit 3
```

`--debug-severity` показывает только вычисленный severity и сырые `priority`/`N`.

Запуск по таймеру каждые 2 минуты:

```bash
cp deploy/kuma-to-iris.service deploy/kuma-to-iris.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now kuma-to-iris.timer
systemctl start kuma-to-iris.service
journalctl -u kuma-to-iris.service -n 50 --no-pager
```

## Состояние

Отправленные алерты кэшируются в `state_file` (по умолчанию
`/var/lib/kuma-to-iris/sent_alerts.json`), чтобы не создавать дубликаты. Удаление файла
приводит к повторной отправке всех алертов из окна `lookback_hours`.
