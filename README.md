# IRIS connectors

Коннекторы, которые заводят события из внешних систем в IRIS.

| Каталог | Источник | Назначение |
|---|---|---|
| `kdp/` | KDP (Kaspersky DDoS Protection) | активные атаки и аномалии → alerts IRIS |
| `mdr/` | Kaspersky MDR | инциденты MDR → alerts IRIS |
| `kuma/` | Kaspersky KUMA | алерты KUMA → alerts IRIS |

Каждый коннектор самостоятелен: свой конфиг, свой systemd-юнит, свой state-файл.
Секреты живут только в `config.json` на хосте (chmod 600) и в репозиторий не попадают.

Разворачиваются на IRIS-хосте в `/opt/iris/connectors/<name>/` — **без Docker**,
обычный Python-сервис на venv. Подробная пошаговая инструкция для всех трёх:
[INSTALL.md](INSTALL.md).

Патчи и сам IRIS — в соседнем репозитории `iris-stand`.
