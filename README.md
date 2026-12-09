# IRIS connectors

Коннекторы, которые заводят события из внешних систем в IRIS.

| Каталог | Источник | Назначение |
|---|---|---|
| `kdp/` | KDP (Ростелеком) | аномалии KDP -> alerts IRIS |
| `mdr/` | Kaspersky MDR | инциденты MDR -> alerts IRIS |
| `kuma/` | Kaspersky KUMA | алерты KUMA -> alerts IRIS |

Каждый коннектор самостоятелен: свой конфиг, свой systemd-юнит, свой state-файл.
Общее правило — секреты живут только в `config.json` на хосте (chmod 600) и в репозиторий не попадают.

Разворачиваются на IRIS-хосте в `/opt/iris/connectors/<name>/`.
