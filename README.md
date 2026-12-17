# oproxy-rs

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![1C:Enterprise](https://img.shields.io/badge/1C%3AEnterprise-8.3%20%7C%20crserver-ffcc00)](https://github.com/Ailirag/oproxy-rs)
[![Rust](https://img.shields.io/badge/Rust-tokio%20async-orange)](https://github.com/Ailirag/oproxy-rs)

Асинхронный TCP-прокси на Rust для сервера хранилища конфигураций **1С:Предприятие (`crserver`)** с диспетчером маршрутизации по версии Конфигуратора, нативным режимом службы Windows (SCM) и декларативными валидаторами коммитов.

> *Async Rust TCP proxy for **1C:Enterprise (`crserver`)** configuration repository server: Configurator version dispatcher, declarative commit validators (`stop_file`, `comment_regex`), hot-reload rules, native Windows Service (SCM), and Prometheus `/metrics`.*

Вдохновлён оригинальным проектом на OneScript [`infina15/oproxy`](https://github.com/infina15/oproxy) и переписан на `tokio` для стабильной работы под параллельной нагрузкой без блокировок, пауз GC и утечек буферов.

## Возможности

- **Протокол 1C CRServer (`tokio` async):**
  - Полный конечный автомат фрейминга (`HELLO`, `PING`, `END_MARKER`, `POST`/`HTTP`, `Content-Type`/`Content-Length`).
  - Потоковый pass-through для невалидируемых операций и `O(1)`-RAM разбор XML (`<crs:call>`) с пропуском гигантских `<data>` без буферизации в памяти и с ограниченным spool на диск.
- **Диспетчер версий Конфигуратора:**
  - Маршрутизация к нужному `crserver` по атрибуту `version` (`8.3.x.y`) с правилами `exact`, segment-aware `prefix`, `range` (включая `~`), `fallback` / `reject`.
- **Декларативные валидаторы (`rules.toml`):**
  - `stop_file` — блокировка помещения (`DevDepot_commitObjects`) при наличии `.стоп`-файла (автоопределение UTF-8 / CP1251, защита от path traversal, ADS и симлинков).
  - `comment_regex` — проверка комментария к коммиту/изменению версии по регулярному выражению и файлу префиксов с понятным сообщением об ошибке (`crs:call_exception`) в Конфигуратор.
  - Hot-reload правил без перезапуска процесса (`ArcSwap`) и политики `fail_closed` / `fail_open`.
- **Нативный режим службы Windows (SCM) и CLI:**
  - `oproxy run` — консольный запуск (Windows / Linux).
  - `oproxy service {install|uninstall|start|stop|status|run}` — управление службой Windows без внешних обёрток вроде `nssm`.
  - `oproxy validate-config [--check-upstreams] [--strict]` — проверка конфигов и правил.
  - `oproxy test-rules [--json]` — локальное тестирование правил без запуска прокси.
- **Наблюдаемость:**
  - HTTP-эндпоинты `/healthz`, `/readyz`, `/metrics` и структурированное логирование (`pretty` / `json`).

## Сборка и тестирование

```powershell
cargo build --release
cargo test -- --test-threads=4
cargo clippy --all-targets -- -D warnings
```

## Быстрый старт

См. готовые шаблоны конфигурации в [`examples/config.example.toml`](examples/config.example.toml) и [`examples/rules.example.toml`](examples/rules.example.toml):

```powershell
oproxy.exe validate-config -c examples\config.example.toml --strict
oproxy.exe run -c examples\config.example.toml
```

Установка как службы Windows:

```powershell
oproxy.exe service install -c C:\oproxy\config.toml --start-type auto
oproxy.exe service start
```

### Разрешение путей в `config.toml` и `rules.toml`

- **Относительные пути** (`temp_dir`, `logging.file`, `validators.rules_file` в `config.toml`; `stop_dir`, `prefixes_file` в `rules.toml`) вычисляются относительно каталога, в котором лежит соответствующий файл конфигурации.
- **Абсолютные пути** (например `D:\1C_Repo`, `D:\1C_Repo\список_префиксов`, `D:\Oproxy-rs\logs\oproxy.log`) используются **как есть**, без привязки к каталогу конфига — удобно, когда сам прокси и служба лежат в одном каталоге, а стоп-файлы и список префиксов — в корне каталога хранилищ 1С.

## Лицензия

[MIT](LICENSE)
