Документ описывает назначение сервиса, конфигурацию, особенности, сравнение с аналогами, запуск для разработки/тестов и production, все эндпоинты и работу с метриками Prometheus.
---

## 1. Назначение сервиса

**Guardian** - высокопроизводительный HTTP/HTTPS-прокси на Go (`fasthttp`) с:

- фильтрацией трафика по правилам (Filter Engine);
- RBAC и JWT (локальный HS256 и/или внешний OAuth2/IdP);
- защитой от SSRF (блокировка private/loopback/link-local/CGNAT/metadata);
- rate limit и лимитом соединений на IP;
- Admin REST API для правил, пользователей и статистики;
- метриками Prometheus;
- опциональной публикацией событий в Kafka.

### Для чего он нужен

Типичные сценарии:

- корпоративный / edge-прокси с централизованными ACL;
- фильтрация исходящего HTTP(S) трафика приложений;
- единая точка политики: allow / block / modify запроса;
- аудит и квоты пользователей без обращения в БД на каждый запрос (квота в JWT).

### Что сервис делает и чего не делает

| Делает | Не делает |
|--------|-----------|
| Forward HTTP и CONNECT (туннель HTTPS) | Не является полноценным forward-proxy с PAC/WPAD UI |
| Правила в PostgreSQL + hot reload | Не заменяет WAF уровня ModSecurity / полный L7 IDS |
| Проверка чужих OAuth2-токенов (introspection/JWKS) | Не является OAuth2 Authorization Server / IdP |
| Кэш правил/токенов (Redis или память) | Не кэширует ответы по умолчанию |
| Метрики и health/ready | Не включает встроенный UI админки (только REST API) |

### Порты

| Порт | Назначение |
|------|------------|
| **8080** | Прокси (клиенты: `curl -x`, системный HTTP proxy) |
| **8081** | Admin API, `/health`, `/ready` |
| **9090** | Prometheus `/metrics`, `/health` |

### Путь обработки прокси-запроса

1. Лимит соединений на IP (`ConnTracker`)
2. Лимит размера тела
3. Rate limit по IP (и по пользователю, если есть JWT)
4. JWT (опционально; обязателен при `require_auth_for_proxy: true`)
5. Filter Engine (первое совпавшее правило по приоритету)
6. SSRF-проверка целевого хоста
7. Forward HTTP или CONNECT / Block / Modify

### Сравнение с подобными решениями

| Критерий | Guardian | Squid | Nginx (stream/proxy) | Envoy / Traefik | Корпоративные SWG (Zscaler и т.п.) |
|----------|----------|-------|----------------------|-----------------|-------------------------------------|
| Фокус | Фильтрация + RBAC + API правил | Классический forward proxy, ACL | Reverse proxy / LB | Service mesh / edge | Облачный secure web gateway |
| Правила | JSON-дерево условий, Admin API | ACL-файлы, ICAP | Конфиг / Lua | Filters, Lua, WASM | Политики в облаке |
| Auth | JWT/OAuth2, квоты в токене | Basic/NTLM и др. | Обычно на edge | JWT, OIDC | SSO / IdP |
| Язык / perf | Go, fasthttp | C | C | C++ | SaaS |
| SSRF-защита исходящих | Встроена | Настраивается ACL | Не цель продукта | Настраивается | Да |

**Когда что выбирать**:

| Решение | Выбирайте, если… |
|---------|------------------|
| **Guardian** | Нужен **свой** шлюз исходящего HTTP(S) с правилами в БД, Admin API, RBAC/JWT и деплоем в своём Go/k8s-контуре. Политики меняете вы, без покупки SaaS. |
| **Squid** | Нужен проверенный годами **классический forward proxy** (кэш, ACL-файлы, ICAP, огромная экосистема). Меньше "API-first", больше традиционной админской настройки. |
| **Nginx** | Задача - **отдать свой сайт/API наружу** или балансировать бэкенды (reverse proxy / load balancer). Это не замена исходящему фильтрующему прокси для доступа в интернет. |
| **Envoy / Traefik** | Нужен **динамический edge или service mesh**: маршрутизация микросервисов, discovery, mTLS между сервисами. Фильтрация "кто в интернет" - не главная цель. |
| **SWG (Zscaler и аналоги)** | Нужна **готовая облачная безопасность** (категории URL, антивирус, DLP, compliance) "из коробки", без своей разработки и эксплуатации прокси. |

**Краткий вывод:** Guardian ближе к "программируемому filtering proxy с Admin API", чем к универсальному reverse-proxy или SaaS SWG. Его сила - правила в БД, RBAC, метрики и горизонтальное масштабирование без локальных сессий.

---

## 2. Конфигурация

### 2.1. Как загружается конфиг

1. Файл (по умолчанию `configs/config.yaml`, флаг `-config`).
2. Переменные окружения с префиксом **`GUARDIAN_`**.

**Имена env:** в ключе YAML точки заменяются на `_`, добавляется префикс.

| YAML | Env |
|------|-----|
| `auth.jwt_secret` | `GUARDIAN_AUTH_JWT_SECRET` |
| `server.proxy_addr` | `GUARDIAN_SERVER_PROXY_ADDR` |
| `proxy.allow_private_targets` | `GUARDIAN_PROXY_ALLOW_PRIVATE_TARGETS` |

Значение из env **перекрывает** файл (Viper `AutomaticEnv`).

Пример локальных переменных: `configs/config.local.env.example`.

### 2.2. Справочник ключей

#### `server` - HTTP-серверы Guardian

| Ключ | Тип | По умолчанию | Описание |
|------|-----|--------------|----------|
| `proxy_addr` | string | `:8080` | Адрес прокси |
| `admin_addr` | string | `:8081` | Admin API + health/ready |
| `metrics_addr` | string | `:9090` | Prometheus + `/health` |
| `read_timeout` | duration | `30s` | Таймаут чтения |
| `write_timeout` | duration | `30s` | Таймаут записи |
| `idle_timeout` | duration | `60s` | Idle keep-alive (прокси) |
| `max_conns` | int | `10000` | Concurrency fasthttp (прокси) |
| `max_request_body` | int | `10485760` | Макс. тело запроса (байты) |
| `shutdown_timeout` | duration | `30s` | Graceful shutdown |
| `trusted_proxies` | []string | `[]` | CIDR (или IP), от которых доверяются `X-Forwarded-For` / `X-Real-IP` |

#### `proxy` - исходящий клиент к upstream

| Ключ | Тип | По умолчанию | Описание |
|------|-----|--------------|----------|
| `max_conns_per_host` | int | `1000` | Пул соединений на хост |
| `read_timeout` | duration | `30s` | Чтение ответа upstream |
| `write_timeout` | duration | `30s` | Запись в upstream |
| `dial_timeout` | duration | `5s` | Dial (CONNECT) |
| `max_idle_conn_duration` | duration | `30s` | Idle в пуле |
| `dns_cache_ttl` | duration | `1h` | DNS cache dialer |
| `dial_concurrency` | int | `4096` | Параллелизм dial |
| `buffer_size` | int | `32768` | Буфер копирования туннеля |
| `allow_private_targets` | bool | `false` | Разрешить private/local цели (**в prod оставьте false**) |

#### `postgres`

| Ключ | Тип | По умолчанию | Описание |
|------|-----|--------------|----------|
| `dsn` | string | local DSN | Основная БД |
| `max_conns` | int32 | `50` | Макс. соединений пула |
| `min_conns` | int32 | `5` | Мин. соединений |
| `max_conn_lifetime` | duration | `1h` | Время жизни соединения |
| `max_conn_idle_time` | duration | `30m` | Idle в пуле |
| `read_replica_dsn` | string | `""` | Опциональная read-replica |

#### `redis`

| Ключ | Тип | По умолчанию | Описание |
|------|-----|--------------|----------|
| `enabled` | bool | `true` | Использовать Redis; иначе только память |
| `addr` | string | `localhost:6379` | Адрес |
| `password` | string | `""` | Пароль |
| `db` | int | `0` | Номер БД |
| `pool_size` | int | `100` | Размер пула |

При недоступности Redis на старте сервис пишет warning и переключается на in-memory кэш.

#### `auth`

| Ключ | Тип | По умолчанию | Описание |
|------|-----|--------------|----------|
| `jwt_secret` | string | `""` | Секрет HS256 (≥16, не дефолтный); обязателен при локальном JWT/bootstrap |
| `jwt_issuer` | string | `guardian` | Issuer JWT / проверка OAuth2 JWT |
| `token_cache_ttl` | duration | `10m` | TTL кэша проверенных токенов |
| `oauth2_enabled` | bool | `false` | Включить внешний валидатор |
| `oauth2_introspect_url` | string | `""` | RFC 7662 introspection (opaque) |
| `oauth2_jwks_url` | string | `""` | JWKS для RSA JWT (приоритетнее introspection) |
| `require_auth_for_proxy` | bool | `false` | Требовать JWT на `:8080` |
| `bootstrap_token` | string | `""` | **Только dev:** включает `POST /api/v1/auth/token` |

#### `cache`

| Ключ | Тип | По умолчанию | Описание |
|------|-----|--------------|----------|
| `enabled` | bool | `true` | Общий флаг кэша |
| `rules_ttl` | duration | `30s` | TTL кэша правил + период reload |
| `response_ttl` | duration | `60s` | TTL response cache |
| `response_enabled` | bool | `false` | Кэш ответов (осторожно) |

Response cache (если включён): только анонимные GET без `Cookie`/`Authorization`, ответ `200` с `Cache-Control: public`, без `Set-Cookie` и `Vary`.

#### `queue`

| Ключ | Тип | По умолчанию | Описание |
|------|-----|--------------|----------|
| `enabled` | bool | `false` | Публикация событий |
| `backend` | string | `none` | `kafka` или `none` |
| `brokers` | string | `localhost:9092` | Список брокеров через запятую |
| `topic` | string | `guardian-events` | Топик |
| `group_id` | string | `guardian` | Используется как **Kafka client ID** (не consumer group) |

#### `rate_limit`

| Ключ | Тип | По умолчанию | Описание |
|------|-----|--------------|----------|
| `enabled` | bool | `true` | Включить лимиты |
| `default_rps` | int | `1000` | RPS по умолчанию (и fallback квоты) |
| `burst` | int | `2000` | Burst token bucket |
| `per_ip_limit` | int | `500` | RPS на IP |
| `max_conns_per_ip` | int | `100` | Одновременные запросы на IP |

#### `log`

| Ключ | Тип | По умолчанию | Описание |
|------|-----|--------------|----------|
| `level` | string | `info` | Уровень zap |
| `format` | string | `json` | `json` или `console` |
| `persist_requests` | bool | `false` | Синхронная запись `request_logs` в PG (нагрузка на hot path) |

---

## 3. Особенности сервиса

### Аутентификация

- **Прокси (`:8080`)** по умолчанию **анонимный**. OAuth2 не вызывается, пока не передан `Authorization` и не включён `oauth2_enabled`, либо пока не включён `require_auth_for_proxy`.
- **Admin (`:8081`)** требует JWT (кроме `/health`, `/ready` и bootstrap token endpoint).
- Локальный JWT: HS256 + `jwt_secret`.
- Внешний: JWKS (RSA) или introspection → `TokenClaims` (`user_id`/`sub`, `email`, `role`, `active`, `quota_rps`).
- Bootstrap (`bootstrap_token`) - только для разработки; в production отключить.

### OAuth2 / внешний IdP

Guardian **не выдаёт** OAuth2-токены и не реализует Authorization Code / login UI. Он только **проверяет** токены, выданные внешним IdP (Keycloak, Okta, AS и т.п.).

#### Для чего нужен

- Единый корпоративный вход: Admin API и (опционально) прокси принимают те же токены, что и остальной ландшафт.
- Не хранить долгоживущие локальные секреты выдачи JWT на каждом окружении (или свести их к минимуму).
- Центральный отзыв/ротация ключей на стороне IdP (JWKS) или проверка "жив ли токен" (introspection).

#### Как включить

```yaml
auth:
  oauth2_enabled: true
  oauth2_jwks_url: "https://idp.example.com/.well-known/jwks.json"   # предпочтительно для JWT
  # или:
  # oauth2_introspect_url: "https://idp.example.com/oauth/introspect"
  jwt_issuer: "guardian"   # если задан - проверяется iss у JWT (JWKS-режим)
  require_auth_for_proxy: true   # если прокси тоже должен требовать токен IdP
  bootstrap_token: ""            # в prod выключить
```

Env-эквиваленты: `GUARDIAN_AUTH_OAUTH2_ENABLED`, `GUARDIAN_AUTH_OAUTH2_JWKS_URL`, `GUARDIAN_AUTH_OAUTH2_INTROSPECT_URL`.

Режимы проверки (если заданы оба URL, используется **JWKS**):

| Режим | Когда | Поведение |
|-------|--------|-----------|
| **JWKS** | RSA JWT с `kid` | Загрузка ключей с IdP (кэш ~5 мин), проверка подписи и опционально `iss` |
| **Introspection** | Opaque-токен | `POST` form-urlencoded `token=...` на IdP; нужен `active: true` |

Claims → `TokenClaims`: `user_id` или `sub` (UUID), `email`, `role`, `active`, `quota_rps`. Без валидного UUID пользователя токен отклоняется.

При `oauth2_enabled: true` внешний валидатор подключается в `ValidateToken`: после промаха кэша токены идут в IdP/JWKS, **локальный HS256 не используется**. Bootstrap-JWT с `jwt_secret` в этом режиме обычно **не подойдут** - нужен токен IdP.

#### На каких эндпоинтах участвует

OAuth2 вызывается не "по URL IdP из клиента", а внутри Guardian при разборе `Authorization: Bearer ...`:

| Где | Когда дергается проверка (в т.ч. через OAuth2) |
|-----|-----------------------------------------------|
| **Прокси `:8080`** | Есть заголовок `Authorization`, либо `require_auth_for_proxy: true` (без заголовка сразу `401`) |
| **Admin** `POST /api/v1/auth/logout` | Валидация текущего Bearer |
| **Admin** все защищённые `/api/v1/rules*`, `/api/v1/users*`, `/api/v1/stats*` | Через `requirePerm` → `ValidateToken` |
| **Не вызывается** | `GET /health`, `GET /ready` (оба порта), `POST /api/v1/auth/token` (только bootstrap), анонимный прокси без `Authorization` при `require_auth_for_proxy: false` |
| **Метрики `:9090`** | `/metrics`, `/health` - без auth |

Успешный результат кэшируется (`token_cache_ttl`, по умолчанию 10m) - повторные запросы с тем же токеном к IdP не ходят до истечения TTL.

#### Правила использования

1. В production: `oauth2_enabled: true`, один из URL задан, `bootstrap_token` пустой.
2. IdP должен класть в токен/introspection UUID пользователя и нужную `role` (`admin` / `moderator` / `user` / `guest`).
3. Для прокси с обязательным логином - `require_auth_for_proxy: true`.
4. Сеть: инстансы Guardian должны достучаться до JWKS/introspection URL (firewall, DNS, TLS).
5. Не смешивайте ожидание локального bootstrap-JWT и OAuth2 на одном контуре без понимания, что при включённом OAuth2 побеждает внешний валидатор.

#### Плюсы и минусы

| Плюсы | Минусы |
|-------|--------|
| Единый IdP со всеми сервисами компании | Зависимость от доступности IdP (introspection на каждый cache miss) |
| Не нужно раздавать локальный `jwt_secret` для выдачи токенов пользователям | Guardian сам логин/consent не делает - нужен клиент/портал IdP |
| JWKS: проверка без round-trip на каждый запрос (после кэша ключей и токена) | При `oauth2_enabled` локальный HS256-bootstrap практически бесполезен |
| Introspection: мгновенный учёт отзыва на стороне IdP (после TTL кэша токена) | Introspection добавляет latency и нагрузку на IdP |
| Claims сразу дают RBAC и `quota_rps` без `GetUser` на hot path | Нужна договорённость по claims (`sub`/`user_id` = UUID, `role`, …) |
| | Ошибка конфигурации (нет URL при `oauth2_enabled`) - сервис не стартует |

### RBAC

| Роль | Права |
|------|-------|
| `admin` | rules R/W, users R/W, stats, proxy |
| `moderator` | rules R/W, stats, proxy |
| `user` | rules R, stats, proxy |
| `guest` | только proxy |

### Правила фильтрации

- Действия: `allow`, `block`, `modify`.
- Приоритет: больше = раньше; первое совпадение побеждает.
- Условия: `AND` / `OR` / `NOT` и листовые операторы (`eq`, `in`, `regex`, …).
- Поля: `method`, `url`, `path`, `query`, `host`, `ip`, `content_type`, `body_size`, `body`, `header.*`, `user_id`, `role`.
- Пустой `AND`/`OR` без детей отклоняется валидацией.

Подробнее: [admin-guide.md](./admin-guide.md).

### Безопасность

- SSRF: private/loopback/link-local/CGNAT/ULA/localhost блокируются при `allow_private_targets: false`.
- `Authorization` и hop-by-hop заголовки не уходят на upstream.
- XFF учитывается только от `trusted_proxies`.
- Деактивация пользователя: override в кэше (`auth:user:{id}`) до TTL.

### Масштабирование

- Инстансы stateless (нет локальных сессий).
- Rate limit in-process; в кластере для согласованного RPS предпочтителен Redis (`IncrRate`).
- Перед несколькими репликами - LB (пример HAProxy: `deploy/haproxy/`).

### Наблюдаемость

- `:9090/metrics` - Prometheus.
- `:8081/health`, `:8081/ready` - liveness/readiness (ready = приложение поднялось и готово принимать трафик).
- Audit / request logs → Kafka (если включено) и опционально PG.

---

## 4. Запуск для разработки и тестирования

### Требования

- Go **1.27+**
- Docker Compose
- OpenSSL (секреты)
- Python 3 (пример извлечения `access_token`)
- `hey` для load-test (`make hey-install`)

### 4.1. Инфраструктура

```bash
docker compose up -d postgres redis
```

Схема БД применяется из `migrations/` при первом старте Postgres (init volume в `compose.yaml`).

Повторный migrate вручную:

```bash
make migrate-install
make migrate-up
```

Пользователь по умолчанию: `admin@guardian.local` (роль `admin`).

### 4.2. Секреты и запуск бинарника

```bash
export GUARDIAN_AUTH_JWT_SECRET="$(openssl rand -hex 32)"
export GUARDIAN_AUTH_BOOTSTRAP_TOKEN="$(openssl rand -hex 16)"
export GUARDIAN_LOG_FORMAT=console   # удобнее в терминале

go mod download
make run
# эквивалент: go build -o bin/guardian ./cmd/proxy && ./bin/guardian -config configs/config.yaml
```

Проверка:

```bash
curl -s http://127.0.0.1:8081/health
curl -s http://127.0.0.1:8081/ready
curl -x http://127.0.0.1:8080 http://example.com/
```

### 4.3. Bootstrap JWT и правило

```bash
TOKEN=$(curl -s -X POST http://127.0.0.1:8081/api/v1/auth/token \
  -H "X-Bootstrap-Token: $GUARDIAN_AUTH_BOOTSTRAP_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@guardian.local"}' \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

curl -s -X POST http://127.0.0.1:8081/api/v1/rules \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "Block malicious IPs",
    "priority": 100,
    "enabled": true,
    "conditions": {
      "operator": "AND",
      "rules": [
        {"field": "ip", "operator": "in", "value": ["1.2.3.4"]},
        {"field": "method", "operator": "in", "value": ["POST","PUT"]}
      ]
    },
    "action": "block",
    "response": {"status": 403, "body": "Access denied"}
  }'
```

### 4.4. Запуск всего стека в Docker

```bash
make docker-up
# или: docker compose up -d --build postgres redis proxy
```

Профили:

```bash
docker compose --profile kafka up -d
docker compose --profile monitoring up -d   # Prometheus :9091, Grafana :3000
```

### 4.5. Тесты и качество

```bash
make test                 # go test ./...
make lint                 # golangci-lint (см. .golangci.yaml)
make openapi-check        # актуальный docs/openapi.yaml
make load-test            # hey через HTTP-прокси
```

Корректный load-test (обязательно `-x` с схемой `http://`):

```bash
hey -n 10000 -c 100 -x http://127.0.0.1:8080 http://example.com/
```

При большом `-c` ожидаемы ответы **429** (rate limit) - это штатно. Для почти всех **200** снизьте concurrency или поднимите лимиты в конфиге.

### 4.6. Postman / клиенты

Прокси задаётся **настройками клиента** (Proxy = `127.0.0.1:8080`), а URL запроса - целевой (`http://example.com/`).  
Не используйте `http://127.0.0.1:8080/http://example.com/` - Guardian воспримет Host `127.0.0.1` и вернёт SSRF **403**.

---

## 5. Запуск для production

### 5.1. Чеклист перед выкладкой

- [ ] Сильный `GUARDIAN_AUTH_JWT_SECRET` (или чистый OAuth2 без локального bootstrap)
- [ ] `auth.bootstrap_token` **пустой** / не задан
- [ ] `proxy.allow_private_targets: false`
- [ ] `auth.require_auth_for_proxy` - по политике безопасности
- [ ] При внешнем IdP: `oauth2_enabled: true` + `oauth2_jwks_url` и/или `oauth2_introspect_url`
- [ ] `server.trusted_proxies` = CIDR балансировщиков
- [ ] PostgreSQL с SSL и миграциями; секреты не в git
- [ ] Redis для кэша/кластерного rate limit
- [ ] `cache.response_enabled: false` (пока нет явной необходимости)
- [ ] `log.persist_requests: false` на hot path; аудит - через Kafka при необходимости
- [ ] TLS на LB (Guardian по умолчанию слушает plain HTTP)
- [ ] Admin API (`:8081`) не торчит в публичный интернет без ACL/mTLS/VPN
- [ ] Probes: liveness `/health`, readiness `/ready` на **admin** порту
- [ ] HPA / несколько реплик + LB

### 5.2. Рекомендуемый production-конфиг (через env)

```bash
export GUARDIAN_AUTH_JWT_SECRET="..."          # или отключить локальный JWT при чистом OAuth2
export GUARDIAN_AUTH_BOOTSTRAP_TOKEN=""
export GUARDIAN_AUTH_OAUTH2_ENABLED=true
export GUARDIAN_AUTH_OAUTH2_JWKS_URL="https://idp.example.com/.well-known/jwks.json"
export GUARDIAN_AUTH_REQUIRE_AUTH_FOR_PROXY=true
export GUARDIAN_PROXY_ALLOW_PRIVATE_TARGETS=false
export GUARDIAN_SERVER_TRUSTED_PROXIES="10.0.0.0/8"
export GUARDIAN_POSTGRES_DSN="postgres://...@db:5432/guardian?sslmode=require"
export GUARDIAN_REDIS_ENABLED=true
export GUARDIAN_REDIS_ADDR="redis:6379"
export GUARDIAN_LOG_FORMAT=json
export GUARDIAN_LOG_LEVEL=info
export GUARDIAN_QUEUE_ENABLED=true
export GUARDIAN_QUEUE_BACKEND=kafka
export GUARDIAN_QUEUE_BROKERS="kafka-1:9092,kafka-2:9092"
```

### 5.3. Контейнер

Образ собирается из корневого `Dockerfile` (Go 1.27 multi-stage → alpine).

```bash
docker build -t guardian:latest .
docker run --rm -p 8080:8080 -p 8081:8081 -p 9090:9090 \
  -e GUARDIAN_AUTH_JWT_SECRET=... \
  -e GUARDIAN_POSTGRES_DSN=... \
  -e GUARDIAN_REDIS_ADDR=redis:6379 \
  guardian:latest
```

### 5.4. Kubernetes

Пример: `deploy/k8s/deployment.yaml` - Deployment (3 реплики), Service, HPA по CPU, probes на admin, scrape annotations для Prometheus.

Секреты вынесите в `Secret` (`postgres-dsn`, `jwt-secret`). Не храните их в манифестах репозитория.

### 5.5. Балансировщик

Пример HAProxy: `deploy/haproxy/haproxy.cfg` - round-robin на proxy, health-check `GET /ready` на admin-порту бэкендов.

Клиенты должны ходить на LB как на **HTTP-прокси** (`Proxy` / `-x`), а не как на reverse-proxy с path-prefix URL.

### 5.6. Миграции БД

Перед выкладкой новой версии:

```bash
DATABASE_URL='postgres://.../guardian?sslmode=require' make migrate-up
```

### 5.7. Откат и сигналы

- `SIGINT` / `SIGTERM` → graceful shutdown (`shutdown_timeout`), закрытие queue и пулов БД.
- `ready` становится `false` в начале shutdown.

---

## 6. Эндпоинты

Guardian слушает **три порта**. OpenAPI ([openapi.yaml](./openapi.yaml)) описывает Admin API (`:8081`). Прокси и метрики - по фактическому коду.

Общие правила Admin API:

- база: `http://<host>:8081`;
- где указан Bearer - заголовок `Authorization: Bearer <jwt>`;
- ошибки обычно `{"error":"<текст>"}`;
- права RBAC: `rules:read` / `rules:write`, `users:read` / `users:write`, `stats:read`, `proxy:access`.

---

### 6.1. Прокси - порт `:8080`

Отдельных REST-путей нет: порт работает как **HTTP-прокси**.

#### HTTP forward

| | |
|--|--|
| **Назначение** | Проксирование обычного HTTP к upstream |
| **Как вызывать** | Клиент в режиме proxy: `curl -x http://127.0.0.1:8080 http://example.com/` |
| **Auth** | Опционально `Authorization: Bearer <jwt>`. Обязателен, если `require_auth_for_proxy: true` |
| **Успех** | Ответ upstream (статус/тело), при необходимости изменённый правилом `modify`; для подходящего анонимного GET возможен ответ из кэша |
| **Типичные ошибки** | `401` — токен отсутствует или невалиден при `require_auth_for_proxy: true`; `403` — SSRF либо у распознанной роли нет права `proxy:access`; block-правило — статус из правила (`403` по умолчанию); `413` — превышен размер тела; `429` — превышен rate limit по IP, пользовательская квота или лимит соединений; `502` — ошибка подключения или обмена с upstream |

Если `require_auth_for_proxy: false`, отсутствующий или невалидный токен не вызывает `401`: запрос продолжает обрабатываться как анонимный. Перед upstream снимаются hop-by-hop-заголовки, `Authorization` и `Proxy-Authorization`. Применяются Filter Engine и SSRF-проверка цели.

#### HTTPS CONNECT

| | |
|--|--|
| **Назначение** | TCP-туннель для HTTPS (и любого TLS) |
| **Как вызывать** | `curl -x http://127.0.0.1:8080 https://example.com/` |
| **Auth / лимиты** | Те же, что у HTTP forward |
| **Успех** | `200` Connection Established, далее туннель |
| **Ошибки** | Как выше; цель private/local → blocked |

**Нельзя:** `GET http://127.0.0.1:8080/http://example.com/` - Host будет `127.0.0.1`, сработает SSRF.

---

### 6.2. Admin API - порт `:8081`

Источник правил вызова: [openapi.yaml](./openapi.yaml).

#### Служебные

##### `GET /health`

| | |
|--|--|
| **Назначение** | Liveness: процесс жив |
| **Auth** | Нет |
| **Ответ** | `200` `{"status":"ok"}` |
| **Использование** | Kubernetes livenessProbe, мониторинг |

##### `GET /ready`

| | |
|--|--|
| **Назначение** | Readiness: готов принимать трафик |
| **Auth** | Нет |
| **Ответ** | `200` `{"status":"ready"}`; `503` если ещё не готов / идёт shutdown |
| **Использование** | readinessProbe, health-check балансировщика |

#### Аутентификация

##### `POST /api/v1/auth/token`

| | |
|--|--|
| **Назначение** | Выпуск JWT для разработки (bootstrap) |
| **Условие** | Задан `auth.bootstrap_token`; иначе `404` |
| **Заголовки** | `X-Bootstrap-Token` (обязателен), `Content-Type: application/json` |
| **Тело** | `{"email":"<существующий email>"}` |
| **Ответ** | `200` `{"access_token":"...","token_type":"Bearer"}` |
| **Ошибки** | `400` нет email; `401` неверный bootstrap; `403` user inactive; `404` bootstrap выключен или user not found |

##### `POST /api/v1/auth/logout`

| | |
|--|--|
| **Назначение** | Отзыв текущего JWT (кэш + revoked) |
| **Auth** | Bearer (валидный токен) |
| **Ответ** | `204` без тела |
| **Ошибки** | `401` нет/невалидный токен; `500` сбой отзыва |

#### Правила фильтрации

Права: чтение - `rules:read`; изменение - `rules:write`.

##### `GET /api/v1/rules`

| | |
|--|--|
| **Назначение** | Список правил (страница) |
| **Query** | `page` (int), `limit` (int) |
| **Auth** | Bearer + `rules:read` |
| **Ответ** | `200` страница: `items`, `total`, `page`, `limit`, `total_pages` |
| **Ошибки** | `401`, `403` |

##### `POST /api/v1/rules`

| | |
|--|--|
| **Назначение** | Создание правила |
| **Auth** | Bearer + `rules:write` |
| **Тело** | Rule: обязательны `name`, `priority`, `enabled`, `conditions`, `action` (`allow`\|`block`\|`modify`); опционально `response`, `modify` |
| **Ответ** | `201` созданное правило |
| **Ошибки** | `400` невалидный JSON/условия; `401`, `403` |

##### `GET /api/v1/rules/{id}`

| | |
|--|--|
| **Назначение** | Получение правила |
| **Path** | `id` - UUID |
| **Auth** | Bearer + `rules:read` |
| **Ответ** | `200` правило; `404` не найдено |
| **Ошибки** | `401`, `403`, `404` |

##### `PUT /api/v1/rules/{id}`

| | |
|--|--|
| **Назначение** | Изменение правила |
| **Path** | `id` - UUID |
| **Auth** | Bearer + `rules:write` |
| **Тело** | как при создании |
| **Ответ** | `200` обновлённое правило |
| **Ошибки** | `400`, `401`, `403`, `404` |

##### `DELETE /api/v1/rules/{id}`

| | |
|--|--|
| **Назначение** | Удаление правила |
| **Path** | `id` - UUID |
| **Auth** | Bearer + `rules:write` |
| **Ответ** | `204` |
| **Ошибки** | `401`, `403`, `404` |

##### `POST /api/v1/rules/{id}/test`

| | |
|--|--|
| **Назначение** | Проверить, сработает ли правило на заданном контексте (без проксирования) |
| **Path** | `id` - UUID |
| **Auth** | Bearer + `rules:read` |
| **Тело** | `RequestContext`: `method`, `url`, `path`, `query`, `host`, `ip`, `headers`, `body`, `content_type`, `body_size`, `user_id`, `role` |
| **Ответ** | `200` результат теста (совпало / нет) |
| **Ошибки** | `401`, `403`, `404` |

#### Пользователи

Права: чтение - `users:read`; изменение - `users:write` (обычно роль `admin`).

##### `GET /api/v1/users`

| | |
|--|--|
| **Назначение** | Список пользователей |
| **Query** | `page`, `limit` |
| **Auth** | Bearer + `users:read` |
| **Ответ** | `200` страница пользователей |
| **Ошибки** | `401`, `403` |

##### `POST /api/v1/users`

| | |
|--|--|
| **Назначение** | Создание пользователя |
| **Auth** | Bearer + `users:write` |
| **Тело** | User: `email`, `role`, `active`, `quota_rps`, … |
| **Ответ** | `201` пользователь (если `quota_rps` = 0, подставляется 1000) |
| **Ошибки** | `400`, `401`, `403` |

##### `GET /api/v1/users/{id}`

| | |
|--|--|
| **Назначение** | Получение пользователя |
| **Path** | `id` - UUID |
| **Auth** | Bearer + `users:read` |
| **Ответ** | `200` / `404` |
| **Ошибки** | `401`, `403`, `404` |

##### `PUT /api/v1/users/{id}`

| | |
|--|--|
| **Назначение** | Изменение пользователя (в т.ч. `active`, `quota_rps`, `role`) |
| **Path** | `id` - UUID |
| **Auth** | Bearer + `users:write` |
| **Тело** | User |
| **Ответ** | `200` |
| **Ошибки** | `400`, `401`, `403`, `404` |
| **Особенность** | Пишет override активности в кэш (TTL ~10 мин) |

##### `DELETE /api/v1/users/{id}`

| | |
|--|--|
| **Назначение** | Удаление пользователя |
| **Path** | `id` - UUID |
| **Auth** | Bearer + `users:write` |
| **Ответ** | `204` |
| **Ошибки** | `401`, `403`, `404` |

#### Статистика

Право: `stats:read`.

##### `GET /api/v1/stats`

| | |
|--|--|
| **Назначение** | Сводка: total/blocked requests, active connections/tunnels |
| **Auth** | Bearer + `stats:read` |
| **Ответ** | `200` объект Stats |
| **Ошибки** | `401`, `403` |

##### `GET /api/v1/stats/rules`

| | |
|--|--|
| **Назначение** | Топ срабатываний по `rule_id` из `request_logs` (hits, avg_ms) |
| **Auth** | Bearer + `stats:read` |
| **Ответ** | `200` массив `{rule_id, hits, avg_ms}` |
| **Ошибки** | `401`, `403`; пусто, если логи в PG не пишутся |

##### `GET /api/v1/stats/users`

| | |
|--|--|
| **Назначение** | Топ запросов по `user_id` из `request_logs` |
| **Auth** | Bearer + `stats:read` |
| **Ответ** | `200` массив `{user_id, requests, avg_ms}` |
| **Ошибки** | `401`, `403` |

**CRUD** для rules/users - набор Create/Read/Update/Delete (`POST` / `GET` / `PUT` / `DELETE`), не отдельный HTTP-метод.

---

### 6.3. Метрики и health - порт `:9090`

| Метод | Путь | Назначение | Auth |
|-------|------|------------|------|
| GET | `/metrics` | Экспорт Prometheus | Нет |
| GET | `/health` | Простой health (`{"status":"ok"}`) | Нет |

`/ready` на этом порту **нет** - только на `:8081`.

---

### 6.4. Что делать с выводом Prometheus

#### Что отдаёт `/metrics`

Текстовый exposition format. Основные серии Guardian:

| Метрика | Тип | Смысл |
|---------|-----|--------|
| `guardian_requests_total` | counter | Число запросов (`method`, `status`) |
| `guardian_request_duration_seconds` | histogram | Латентность (`method`) |
| `guardian_active_connections` | gauge | Активные обработки сейчас |
| `guardian_active_tunnels` | gauge | Активные CONNECT-туннели |
| `guardian_bytes_in_total` | counter | Байты от upstream |
| `guardian_bytes_out_total` | counter | Байты к upstream |
| `guardian_blocked_requests_total` | counter | Заблокированные правилами |
| `guardian_rule_hits_total` | counter | Хиты по правилу (`rule_id`, `rule_name`) |

Плюс стандартные process/Go-метрики клиента Prometheus.

#### Куда подключать

1. **Prometheus** scrapит `:9090/metrics` (пример: `deploy/prometheus/prometheus.yml`, job `guardian` → `proxy:9090`).
2. **Kubernetes**: аннотации `prometheus.io/scrape`, `prometheus.io/port: "9090"` в `deploy/k8s/`.
3. **Grafana** (профиль `monitoring` в compose) - дашборды по этим метрикам.

Проверка вручную:

```bash
curl -s http://127.0.0.1:9090/metrics | head
```

#### Какие запросы и алерты иметь в виду

Примеры PromQL:

```promql
# RPS
sum(rate(guardian_requests_total[1m]))

# Доля блокировок
sum(rate(guardian_blocked_requests_total[5m]))
  / sum(rate(guardian_requests_total[5m]))

# p95 латентности
histogram_quantile(0.95, sum(rate(guardian_request_duration_seconds_bucket[5m])) by (le, method))

# 5xx
sum(rate(guardian_requests_total{status=~"5.."}[5m]))

# Активные туннели
guardian_active_tunnels
```

Имеет смысл алертить на:

- резкий рост `guardian_blocked_requests_total` (массовый block / атака / кривое правило);
- рост `5xx` в `guardian_requests_total`;
- аномально высокий `guardian_active_connections` / `guardian_active_tunnels`;
- падение scrape `/metrics` или `/ready` на admin.

#### Чего метрики не заменяют

- Детальный аудит ("кто куда ходил") - логи / Kafka / `request_logs`.
- Агрегаты по правилам из PG - также `GET /api/v1/stats/rules` (нужны записанные логи).
- Метрики - для SLO, capacity и быстрых инцидентов в Grafana/Alertmanager.

---

## 7. Типовые проблемы

| Симптом | Причина | Что делать |
|---------|---------|------------|
| `destination blocked: private or local address` | Цель private/local или Host = `127.0.0.1` | Использовать `-x http://127.0.0.1:8080 http://example.com/`, не path-URL |
| `401` на Admin | Нет/битый JWT | Bootstrap или OAuth2 |
| `404` на `/api/v1/auth/token` | Пустой `bootstrap_token` | Задать только в dev |
| `429` под нагрузкой | Rate limit / max conns per IP | Снизить concurrency или поднять лимиты |
| Слабый/пустой JWT secret при старте | Проверка `WeakSecret` | Задать `GUARDIAN_AUTH_JWT_SECRET` |
| XFF от клиента "проходит" | Пустой `trusted_proxies` | Так и задумано: берётся TCP IP |
| Redis down | Fallback в memory | Проверить `GUARDIAN_REDIS_*`; rate limit кластера ослабнет |

---

## 8. Полезные команды Makefile

| Цель | Действие |
|------|----------|
| `make run` | Сборка + запуск с `configs/config.yaml` |
| `make test` | Юнит-тесты |
| `make lint` | golangci-lint |
| `make openapi` / `openapi-check` | Генерация / проверка OpenAPI |
| `make migrate-up` / `migrate-down` | Миграции PG |
| `make docker-up` / `docker-down` | Compose proxy+deps |
| `make docker-monitoring` | Prometheus + Grafana |
| `make load-test` | Нагрузка через `hey` + HTTP proxy |
| `make hey-install` | Установка `hey` |

---

## 9. Карта репозитория

```
cmd/proxy          - точка входа
cmd/openapi        - генератор OpenAPI
internal/api       - proxy + admin handlers
internal/auth      - JWT, RBAC, rate, OAuth2 validator
internal/filter    - Filter Engine
internal/proxy     - forward / CONNECT / SSRF
internal/repository- PostgreSQL
internal/cache     - Redis + memory
internal/queue     - Kafka / Nop
internal/server    - wiring и lifecycle
configs/           - config.yaml
migrations/        - SQL
deploy/            - k8s, haproxy, prometheus
docs/              - документация
```
