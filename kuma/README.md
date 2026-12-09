# KUMA -> IRIS connector

Тянет алерты из Kaspersky KUMA (`/api/v3/alerts`) и заводит их в IRIS как alerts.

## Что было не так

Исходная версия брала severity из **списка** алертов (`GET /api/v3/alerts`), а в этом ответе поля
`Severity` нет — оно приходит только в детальном объекте (`GET /api/v3/alerts/id/{id}`).
Из-за этого `severity_map.get("")` всегда давал `None`, и все алерты уходили в IRIS
с одним и тем же `IRIS_DEFAULT_SEVERITY_ID`.

## Как исправлено

* severity извлекается из детального объекта (и, если там нет, из списка);
* поддерживаются текстовые названия (`Low/Medium/High/Critical/Info`) и числовые коды;
* если распознать не удалось — используется `IRIS_DEFAULT_SEVERITY_ID` (по умолчанию 4 = Medium);
* добавлен флаг `--debug-severity`: печатает сырые значения severity по каждому алерту,
  чтобы сверить маппинг на реальной KUMA.

Числовые коды по умолчанию трактуются как `0=Info, 1=Low, 2=Medium, 3=High, 4=Critical`.
Если в вашей KUMA шкала другая — поправьте словарь `SEVERITY_BY_CODE` в начале файла.

## Установка

```bash
mkdir -p /opt/iris/connectors/kuma
cp k_to_iris.py /opt/iris/connectors/kuma/
cp config.example.json /opt/iris/connectors/kuma/config.json
chmod 600 /opt/iris/connectors/kuma/config.json
$EDITOR /opt/iris/connectors/kuma/config.json
pip3 install -r requirements.txt
```

Проверка маппинга severity без отправки в IRIS:

```bash
python3 /opt/iris/connectors/kuma/k_to_iris.py --debug-severity
```

Запуск по таймеру:

```bash
cp deploy/kuma-to-iris.service deploy/kuma-to-iris.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now kuma-to-iris.timer
systemctl start kuma-to-iris.service   # разовый прогон
journalctl -u kuma-to-iris.service -n 50 --no-pager
```

## Состояние

Отправленные алерты кэшируются в `state_file` (по умолчанию `/var/lib/kuma-to-iris/sent_alerts.json`),
чтобы не создавать дубликаты.
