# KDP → DFIR-IRIS connector

Забирает события **Kaspersky DDoS Protection по REST API** (исходящий HTTPS, входящих
портов нет) и заводит алерты в IRIS. Эскалация в кейс — **только вручную**.

Вебхук удалён: в проде ingress закрыт, приём входящих событий не используется.

## Как работает

1. Раз в `kdp.poll_interval_seconds` (по умолчанию 60) коннектор опрашивает KDP API:
   активные атаки (`attacks_path`) и активные аномалии (`anomalies_path`).
2. Каждое событие нормализуется в payload и проходит общий пайплайн:
   алерт `alert_source = Kaspersky KDP`, теги `kdp`, `kdp:<kind>`, `kdp-id:<kind>:<id>`, `svc:<ресурс>`.
3. Дедупликация по `attack_id` / `anomaly_id` — повторный опрос не создаёт второй алерт.
4. Событие, пропавшее из активного списка, закрывается (`attack_stop`/`anomaly_stop`)
   с комментарием (длительность, пик) после `close_grace_seconds`.
5. Если эндпоинт аномалий не настроен или упал — аномалии не закрываются
   («нет данных» ≠ «событие закончилось»).
6. Метрики в `/healthz`: `pull.last_success`, `pull.last_error`, `pull.last_stats`.
7. Дашборд активных событий — `GET /` на `127.0.0.1:8088` (доступ через SSH-туннель).

## Конфиг

```json
"kdp": {
  "enabled": true,
  "api_url": "https://<kdp-api-host>/api/v1",
  "attacks_path": "/attacks",
  "anomalies_path": "/anomalies",
  "attacks_method": "GET",
  "anomalies_method": "GET",
  "token": "<api-token>",
  "auth_header": "Authorization",
  "auth_scheme": "Bearer",
  "verify": true,
  "ca_bundle": null,
  "proxy": null,
  "timeout": 30,
  "poll_interval_seconds": 60,
  "close_missing": true,
  "close_grace_seconds": 90
}
```

- `auth_header`/`auth_scheme` — под любую схему авторизации KDP (например `X-Api-Key` + пустая схема).
- `attacks_method`/`anomalies_method` — HTTP-метод на эндпоинт (по умолчанию GET). В кабинете KDP `portal.kdp.global` список атак отдаётся только через **POST** `/api/attacks/` (пустое тело `{}`, ответ `{"data": [...], "count": N}`), аномалии — `GET /api/anomalies/` (просто массив).
- Токен кабинета `portal.kdp.global` — из `localStorage.token` после входа (opaque, ~86 символов), передаётся как `Authorization: Bearer <token>`; живёт, пока жива сессия в кабинете.
- `auto_close.close_case` / `case_closed_state_id` — закрывать кейс вместе с последней аномалией группы (state 9 = Closed в IRIS beta.22).
- `dedupe.anomaly_group_minutes` — окно группировки аномалий: пока по ресурсу есть открытый алерт/кейс, новая аномалия того же ресурса (другая метрика) добавляется в него комментарием, а не создаёт новый кейс. `0` — выключить.
- В кейс пишутся даты: `open_date` = дата начала аномалии, `close_date` = дата окончания; точные метки времени — в описании кейса (`Начало: ...`, `Конец: ...`).
- `refresh_token`/`token_refresh_hours` — авто-обновление сессионного токена: коннектор сам логинится в кабинет раз в N часов (по умолчанию 12), переписывает токен в `config.json` (0600) и подхватывает его без перезапуска. При 401/403 от API обновление запускается сразу.
- Логин/пароль в репозиторий не попадают: читаются из `kdp.login`/`kdp.password` развёрнутого конфига или (приоритетнее) из переменных окружения `KDP_LOGIN`/`KDP_PASSWORD`.
- `verify`/`ca_bundle`/`proxy` — корпоративный TLS и egress-прокси.
- `iris.alert_status_new` / `alert_status_closed` — id статусов в конкретной инсталляции IRIS.
- `thresholds` — границы severity для атак (bps) и аномалий (процент превышения).

## Обновление на стенде (Docker на хосте, без VM)

Полное обновление стенда (коннектор + патчи IRIS) — `stand/update-stand.sh`:

```bash
curl -fsSL https://raw.githubusercontent.com/derkachartem-commits/kaspersky-mdr-iris-sync/main/stand/update-stand.sh -o /root/update-stand.sh
sudo bash /root/update-stand.sh
```

Только коннектор: `SKIP_IRIS=1 sudo bash /root/update-stand.sh`. Подробности — `stand/README.md`.

## Запуск

```bash
docker build -t kdp-iris-sync:1.2 .
docker run -d --name kdp-iris-sync --restart always --network host \
  -v /opt/kdp-iris-sync:/app -w /app -e KDP_CONFIG=config.json kdp-iris-sync:1.2
curl -s http://127.0.0.1:8088/healthz
```

## Проверка без доступа к KDP

Поднять мок, отдающий `[attack]` по `/attacks`, и указать в тестовом конфиге
`api_url: http://127.0.0.1:8099`. Алерт должен появиться в IRIS; после удаления
события из ответа мока — закрыться через grace-период.

## Ограничения

- Схема ответа KDP API уточняется по документации заказчика; маппер терпим
  к вариантам имён (`attack_id|id`, `resource_name|resource|target`, `max_point_values|bps|peak_bps`).
- Нет истории закрытий: если событие завершилось между опросами, длительность берётся
  из `start_time`/`end_time` при их наличии, иначе — от первого опроса до закрытия.

## Авторизация KDP

Коннектор ходит в KDP по HTTPS с одним заголовком. Как он собирается:

```
<kdp.auth_header>: <kdp.auth_scheme> <kdp.token>
```

По умолчанию это `Authorization: Bearer <token>`. Если у вашего API другая схема — например
ключ в `X-Api-Key` без префикса, ставится так:

```json
"kdp": { "auth_header": "X-Api-Key", "auth_scheme": "", "token": "<ключ>" }
```

### Вариант 1. Готовый токен

1. Войти в кабинет `https://portal.kdp.global`.
2. DevTools → Application → Local Storage → ключ `token` (opaque-строка ~86 символов).
3. Прописать в `config.json`:

```json
"kdp": {
  "api_url": "https://portal.kdp.global/api",
  "attacks_path": "/attacks/",
  "attacks_method": "POST",
  "anomalies_path": "/anomalies/",
  "anomalies_method": "GET",
  "token": "<токен из localStorage>",
  "auth_header": "Authorization",
  "auth_scheme": "Bearer",
  "verify": true
}
```

Токен живёт, пока жива сессия в кабинете (примерно сутки). Когда протухнет — KDP начнёт
отдавать 401/403, и алерты перестанут приходить.

### Вариант 2. Авто-обновление токена (рекомендуется)

Коннектор сам логинится в кабинет, получает токен и переписывает его в `config.json`
(файл остаётся `0600`). Плюс немедленно перелогинивается при 401/403.

```json
"kdp": {
  "portal_url": "https://portal.kdp.global",
  "signin_path": "/api/auth/signin/",
  "login_type": 1,
  "login": "",
  "password": "",
  "refresh_token": true,
  "token_refresh_hours": 12
}
```

* `login_type`: 1 = email, 2 = телефон, 3 = telegram, 4 = legacy-логин.
* логин/пароль лучше не держать в файле, а задавать переменными окружения — они приоритетнее:

```bash
KDP_LOGIN='user@example.com' KDP_PASSWORD='...' \
  /opt/iris/connectors/kdp/.venv/bin/uvicorn kdp_iris_sync.app:app --host 127.0.0.1 --port 8088
```

В systemd это делается через `Environment=` или `EnvironmentFile=` (файл `0600`).

### Как проверить, что авторизация работает

```bash
# подставить свой api_url, путь и токен
curl -s -o /dev/null -w "%{http_code}\n" \
  -H "Authorization: Bearer <token>" \
  "https://<kdp-api-host>/api/v1/attacks"
```

200/201 — токен рабочий; 401/403 — токен протух или неверная схема; 404 — не тот путь.

В самом коннекторе смотреть `/healthz`: `pull.last_success`, `pull.last_error`.
Ошибка авторизации видна как 401/403 в поле `pull.last_error`.

### Важно про формат конфига

`config.json` — это именно **JSON**, не YAML. Раньше в репозитории пример был в YAML,
и коннектор на нём падал с ошибкой разбора — исправлено: `config.example.json` теперь валидный JSON.
