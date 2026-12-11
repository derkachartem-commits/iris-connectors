# Установка коннекторов без Docker

Все три коннектора — обычные Python-сервисы. Docker нужен только для самого IRIS.
Коннекторы ставятся на тот же хост, где крутится IRIS, и ходят к нему на `127.0.0.1:8446`.

Раскладка по умолчанию:

```
/opt/iris/connectors/
├── kdp/     KDP (Kaspersky DDoS Protection)  — uvicorn, порт 127.0.0.1:8088
├── mdr/     Kaspersky MDR                    — демон, цикл 180 с
└── kuma/    Kaspersky KUMA                   — oneshot + таймер, каждые 2 мин
```

Если хочется держать внутри `/opt/iris-web/connectors` — можно, но не кладите туда
`docker-compose.yml` и не монтируйте каталог в контейнеры: Docker подхватит и создаст мусор.

Общие требования: `python3` (3.10+), `python3-venv`, systemd, доступ по HTTPS к IRIS
(самоподписанный сертификат — поэтому в конфигах `verify: false`).

```bash
apt-get install -y python3 python3-venv
```

Ключ API IRIS (это **не** пароль пользователя):

```bash
docker exec -it iris_db psql -U postgres -d iris_db \
  -c "select api_key from \"user\" where \"user\"='administrator';"
```

---

## KDP (kdp/)

Long-running сервис на uvicorn: опрашивает KDP API, заводит алерты в IRIS, поднимает
локальный дашборд на `127.0.0.1:8088`.

```bash
mkdir -p /opt/iris/connectors/kdp
# скопировать сюда содержимое kdp/ из репозитория:
#   kdp_iris_sync/  config.example.json  requirements.txt  deploy/  README.md

cd /opt/iris/connectors/kdp
python3 -m venv .venv
.venv/bin/pip install -U pip
.venv/bin/pip install -r requirements.txt

cp config.example.json config.json
chmod 600 config.json
```

В `config.json` заполнить:

* `iris.api_url` — `https://127.0.0.1:8446`, `iris.api_key` — ключ administrator, `iris.verify: false`
* `kdp.api_url` — `https://portal.kdp.global/api`, `kdp.token` — токен кабинета
* для `portal.kdp.global`: `attacks_method: "POST"`, `anomalies_method: "GET"`
* `kdp.poll_interval_seconds` — период опроса (60 по умолчанию)

Юнит:

```bash
cp deploy/kdp-iris-sync.service /etc/systemd/system/
# поправить WorkingDirectory и ExecStart, если каталог другой
systemctl daemon-reload
systemctl enable --now kdp-iris-sync
```

Проверка:

```bash
systemctl status kdp-iris-sync --no-pager
curl -s http://127.0.0.1:8088/healthz | head -c 400   # pull.last_success / pull.last_error
journalctl -u kdp-iris-sync -n 50 --no-pager
```

Дашборд слушает только localhost — открывать через туннель:
`ssh -L 8088:127.0.0.1:8088 root@<iris-host>`, затем `http://127.0.0.1:8088/`.

---

## MDR (mdr/)

Демон: тянет инциденты из Kaspersky MDR SaaS по API, заводит алерты в IRIS. Работает
циклом с интервалом из конфига (180 с), состояние и токены — в `state/`.

```bash
mkdir -p /opt/mdr-iris-sync
# скопировать содержимое mdr/ из репозитория

cd /opt/mdr-iris-sync
python3 -m venv .venv
.venv/bin/pip install -U pip
.venv/bin/pip install -r requirements.txt

cp config.example.json config.json
chmod 600 config.json
```

В `config.json` обязательно: `mdr.client_id`, `mdr.refresh_token`, `iris.api_url`,
`iris.api_key`. Токен MDR генерируется в MDR Web Console → Settings → API.

Юнит уже лежит в `deploy/mdr-iris-sync.service`:

```bash
cp deploy/mdr-iris-sync.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now mdr-iris-sync
```

Если в юните указан `User=mdr-sync`, а такого пользователя нет — либо создайте его,
либо уберите строку (иначе будет `status=217/USER`).

Проверка:

```bash
systemctl status mdr-iris-sync --no-pager
tail -50 /opt/mdr-iris-sync/logs/mdr-iris-sync.log
sqlite3 /opt/mdr-iris-sync/state/sync.db "select count(*) from incidents;"
```

Разовый прогон в отладке (сервис на время остановить):

```bash
systemctl stop mdr-iris-sync
.venv/bin/python -m mdr_iris_sync --config config.json --once --log-level DEBUG
systemctl start mdr-iris-sync
```

Если в логе `session/confirm HTTP 409: Already changed` — refresh-токен уже был использован
другой сессией: сгенерировать новый в консоли, прописать в `config.json`, удалить
`state/mdr_tokens.json`, перезапустить сервис.

---

## KUMA (kuma/)

Скрипт по таймеру: забирает алерты из Kaspersky KUMA, заводит их в IRIS. Состояние —
файл со списком отправленных ID (чтобы не дублировать).

```bash
mkdir -p /opt/iris/connectors/kuma
# скопировать содержимое kuma/ из репозитория

cd /opt/iris/connectors/kuma
python3 -m venv .venv
.venv/bin/pip install -U pip
.venv/bin/pip install -r requirements.txt

cp config.example.json config.json
chmod 600 config.json
```

Заполнить `kuma.base_url`, `kuma.token`, `kuma.ui_url_template`, `iris.base_url`,
`iris.api_key`. Путь к состоянию — `state_file`.

Проверить маппинг severity на живой KUMA, ничего не отправляя в IRIS:

```bash
.venv/bin/python k_to_iris.py --debug-severity
```

Установка таймера (каждые 2 минуты):

```bash
cp deploy/kuma-to-iris.service deploy/kuma-to-iris.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now kuma-to-iris.timer
systemctl start kuma-to-iris.service        # разовый прогон
journalctl -u kuma-to-iris.service -n 50 --no-pager
```

---

## Общее

* Каталог `config.json` — всегда `chmod 600`; `.env`-вариант не нужен, коннекторы читают JSON.
* Секретов в репозитории нет: только `config.example.json` с плейсхолдерами.
* Проверка связки с IRIS вручную:

```bash
curl -sk -H "Authorization: Bearer <api_key>" https://127.0.0.1:8446/api/v2/cases | head -c 200
```

* Обновление коннектора = заменить файлы пакета, `pip install -r requirements.txt` при смене
зависимостей, `systemctl restart <unit>`. Каталоги `state/` и `logs/` при этом не трогаются.

---

## MDR: автоматическое создание кейсов из алертов

По умолчанию кейс из алерта MDR **создаётся автоматически** (`allow_case_creation: true` в
`config.py` и в примере конфига). Если автокейсы не нужны — отключается явно:

```json
"safety": {
  "allow_alert_creation": true,
  "allow_case_creation": true,
  "allow_status_changes": false,
  "allow_comments": false
},
"mapping": {
  "mode": "escalate"
}
```

* `mode: "escalate"` — на каждый алерт создаётся свой кейс (`iris.escalate_alert`).
* `mode: "merge"` — алерт привязывается к существующему кейсу; тогда обязателен
  `merge_target_case_id` или `merge_target_by_tenant`, иначе цикл упадёт с
  «cannot merge incident ... no target case configured».
* `iris.classification_id` — классификация кейса, `iris.case_status_id` — стартовый статус.
* Шаблон кейса: `mapping.case_template_id` или правила `mapping.case_template_rules`
  (по умолчанию выбирается по тенанту/приоритету); если шаблон не найден — кейс создаётся без него.

После правки — `systemctl restart mdr-iris-sync`.

Важно: кейс создаётся в момент обработки инцидента (новый или обновлённый в MDR). Уже
залитые ранее алерты сами не «доэскалируются», пока инцидент не обновится на стороне MDR.
Проверить, у кого кейса нет:

```bash
sqlite3 /opt/mdr-iris-sync/state/sync.db \
  "select incident_id, alert_id, case_id from incidents where case_id is null or case_id = 0;"
```

В логе успешная эскалация видна как `incident ... linked to IRIS case #N`, в итогах цикла —
`cases_created`. При выключенной политике в логе будет
`case creation disabled by safety policy (safety.allow_case_creation=false)`.

### Комментарии и закрытие: что включается отдельно

Автокейсы — это только создание. Синхронизация **комментариев** и **закрытие** алертов/кейсов
управляются двумя другими флагами и по умолчанию **выключены**:

```json
"safety": {
  "allow_alert_creation": true,
  "allow_case_creation": true,
  "allow_status_changes": true,
  "allow_comments": true
}
```

* `allow_comments` — двусторонняя синхронизация комментариев: MDR → IRIS и IRIS → MDR.
  Игнорируемые авторы — `mdr.ignore_comment_authors` и `iris.ignore_comment_authors`,
  лимит обрабатываемых за цикл — `mapping.max_comments_per_cycle` (100).
  Без флага в логе: `comment sync disabled (safety.allow_comments=false)`.
* `allow_status_changes` — синхронизация статусов в обе стороны. Когда MDR закрывает
  инцидент (`closed`/`resolved`), IRIS-алерт переводится в `iris.closed_alert_status_id` (6),
  а кейс — в `iris.closed_case_status_id` (3). Обратное направление тоже работает:
  закрытие в IRIS уходит в MDR. Конфликты решает `mapping.conflict_policy`:
  `mdr_wins` (по умолчанию), `iris_wins` или `last_write`.
  Без флага в логе: `status sync disabled (safety.allow_status_changes=false)`.

Почему они не включены «по умолчанию»: закрытие кейса — необратимое действие в чужой системе,
и включать его без явного решения владельца стенда неправильно. Включаются двумя строками выше.

Проверка после включения (`journalctl -u mdr-iris-sync -f`):

* `status sync: incident ... MDR=closed -> IRIS alert #N / case #M`
* `comment sync: ... comments_mdr_to_iris / comments_iris_to_mdr` в итогах цикла

### Куда попадают комментарии: алерт или кейс

Комментарии в IRIS живут на двух объектах — `/api/v2/alerts/<id>/comments` и
`/api/v2/cases/<id>/comments`. Куда пишет коннектор, определяет
`iris.comments_object`:

| значение | поведение |
|---|---|
| `auto` (по умолчанию) | сначала кейс, если `case_id` есть в state; если API кейса отвечает 404/405 — фолбэк на алерт |
| `case` | только кейс; если кейса нет — алерт |
| `alert` | всегда алерт |

Если комментарии видны на **алерте**, а не на кейсе, причин три:

1. `iris.comments_object` стоит `alert` — поставить `auto` или `case`.
2. На момент синхронизации у инцидента ещё не было `case_id` (кейс не создавался) — тогда
   кандидатов, кроме алерта, не было. Проверка:
   `sqlite3 state/sync.db "select incident_id, alert_id, case_id from incidents where case_id is null;"`
3. API кейса в вашей сборке IRIS отвечает 404/405 — в логе появится
   `comment sync: cases comments unavailable for #N; trying fallback` (теперь это WARNING).

Начиная с версии, где кейс создаётся автоматически, новые инциденты сразу получают `case_id`,
и комментарии идут в кейс. Старые записи, у которых в state `case_id` пуст, продолжат писать
в алерт до следующей обработки инцидента.

### Если IRIS отвечает 400 при эскалации алерта в кейс

Симптом в логе коннектора:

    ingest: failed to import MDR incident <id>
    IrisApiError: POST /api/v2/alerts/escalate/<alert_id> HTTP 400:
    {"message": "Failed to create case from alert"}

Алерт в IRIS уже создан, не создаётся именно кейс, и коннектор повторяет инцидент
каждый цикл. Причины (по коду IRIS):

* в конфиге задан `mapping.case_template_id`, которого нет на этом стенде
  (нумерация шаблонов на разных инсталляциях разная);
* у пользователя из `iris.api_key` нет доступа к клиенту алерта — тогда ответ
  другой: `User not entitled to escalate alerts for the client`;
* на стороне IRIS падает создание кейса (нет состояния `Open`, битые поля алерта).

С версии, где появился этот раздел, коннектор сам повторяет эскалацию без
`case_template_id`, если IRIS ответил именно `Failed to create case from alert`
(в логе будет WARNING `escalate: IRIS refused case creation ... retrying without
case_template_id`). Если после повтора кейс всё равно не создаётся — смотреть
трейсбек IRIS:

    docker logs --since 15m iris_app 2>&1 | grep -A40 "alerts/escalate" | tail -60

и проверить клиента алерта:

    curl -s -H "Authorization: Bearer <api_key>" https://<iris>/api/v2/alerts/<alert_id> \
      | python3 -m json.tool | grep -i customer

Дополнительно: сообщение `comment sync: cases comments unavailable for #N; trying
fallback` означает, что в этой сборке IRIS нет API комментариев кейса
(`/api/v2/cases/<id>/comments`), и комментарии будут писаться в алерт.
