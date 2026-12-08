# sec-gate

**Languages / Языки:** [Русский](#russian) · [English](#english)

---

<a id="russian"></a>

## Русский

**Содержание:**
[Использование](#использование) ·
[Что сканируется](#что-сканируется) ·
[Рекомендации ИИ](#рекомендации-ии) ·
[Docker-образ](#docker-образ) ·
[Интеграция с CI](#интеграция-с-ci) ·
[Разработка](#разработка) ·
[English version ↓](#english)

Инструмент безопасности для подхода shift-left в CI/CD. Одна CLI-утилита, которая
находит секреты, захардкоженные в коде, запускает внешние сканеры (`gosec` для
SAST, `trivy` для SCA и контейнерных образов), приводит все результаты к единой
схеме находок, останавливает сборку при превышении порога критичности и по
желанию просит LLM объяснить самые опасные находки и предложить исправления.

### Использование

```bash
sec-gate scan fs ./path                  # секреты + gosec + trivy fs
sec-gate scan image alpine:3.20          # trivy image
sec-gate scan fs . --fail-on high,critical --format markdown -o security-report.md
```

| Флаг | Назначение |
|---|---|
| `--fail-on <sev>[,<sev>]` | Завершить работу с кодом 1, если есть находка не ниже самой низкой из перечисленных критичностей (`high,critical` ≡ `high`). |
| `--format console\|json\|markdown` | Формат отчёта (по умолчанию `console`). |
| `-o, --output <file>` | Записать отчёт в файл вместо stdout. |
| `--webhook-url <url>` | Отправить POST-запросом агрегированные метрики (количество по критичности и категориям, без деталей находок). |
| `--require-tools` | Завершить работу с кодом 2, если `trivy` (или `gosec` для Go-модулей) не найден, вместо того чтобы его пропустить. Проверка выполняется до начала сканирования. |
| `--ai-explain` | Добавить объяснения и исправления от LLM для находок CRITICAL/HIGH. |

**Коды возврата:** `0` — успех · `1` — контроль качества (quality gate) не пройден ·
`2` — ошибка использования или выполнения. Статусы и предупреждения выводятся в
stderr, поэтому `--format json > out.json` даёт чистый JSON.

### Что сканируется

- **Секреты** (встроенный сканер): регулярные выражения для ключей AWS, токенов
  GitHub, токенов Telegram-ботов, приватных ключей и bearer-токенов, а также
  проверка энтропии Шеннона для поиска неизвестных API-ключей. Пропускаются
  `.git`, `node_modules`, `vendor`, бинарные файлы, файлы больше 1 МиБ и
  lock-файлы. Добавьте `sec-gate:ignore` в конец строки, чтобы подавить находки
  в ней.
- **SAST**: `gosec` (в целевой директории должен быть `go.mod`).
- **SCA / контейнеры**: `trivy` (только поиск уязвимостей; секреты уже покрыты
  встроенным сканером).

Если `trivy` или `gosec` не установлен, выводится предупреждение и сканер
пропускается, поэтому **по умолчанию пропущенный сканер не приводит к провалу
контроля качества**. Передайте `--require-tools` в CI, чтобы отсутствие бинарного
файла завершало работу с кодом 2. (`gosec` требуется, только если в цели есть
`go.mod`, так что проекты не на Go не затрагиваются.) Любая другая ошибка сканера
(например, сбой загрузки базы Trivy) прерывает работу с кодом 2.

### Рекомендации ИИ

```bash
export LLM_API_URL=https://api.openai.com/v1   # базовый URL или полный URL /chat/completions
export LLM_API_KEY=...
export LLM_MODEL=gpt-4o-mini                   # необязательно
sec-gate scan fs . --ai-explain
```

- Работает с любым OpenAI-совместимым эндпоинтом. Требуется `https`, кроме
  localhost.
- Значения секретов маскируются перед отправкой, но в запросы всё равно попадают
  пути к файлам, названия правил и фрагменты кода вашего проекта. Используйте
  только тот эндпоинт, которому доверяете.
- За один запуск отправляется не более 25 находок уровня CRITICAL/HIGH. Ошибки
  ИИ приводят только к предупреждению и никогда не меняют результат проверки
  контроля качества.

### Docker-образ

```bash
docker build -t sec-gate .                        # лёгкий: sec-gate + trivy
docker build --target full -t sec-gate:full .     # + gosec и тулчейн Go

docker run --rm -v "$PWD:/workspace:ro" sec-gate:full scan fs /workspace --fail-on high
```

Образ запускается от непривилегированного пользователя (uid 10001). Примонтируйте
том в `/home/secgate/.cache`, чтобы переиспользовать базу уязвимостей Trivy между
запусками.

### Интеграция с CI

Workflow `.github/workflows/ci.yml` запускает gofmt, vet и тесты с детектором
гонок, затем собирает образ `full` и сканирует этим инструментом сам репозиторий.
Отчёт в формате Markdown публикуется в сводке задания и как артефакт.

### Разработка

```bash
go test -race ./...
go build -o sec-gate .
```

Структура: `cmd/` (команды Cobra) · `internal/models` (единая структура
`Finding`) · `internal/scanners` (секреты, trivy, gosec) · `internal/ai`
(LLM-советник) · `internal/reporter` (консоль, JSON, Markdown, webhook).

[↑ Наверх](#sec-gate)

---

<a id="english"></a>

## English

**Contents:**
[Usage](#usage) ·
[What it scans](#what-it-scans) ·
[AI remediation](#ai-remediation) ·
[Docker](#docker) ·
[CI](#ci) ·
[Development](#development) ·
[Русская версия ↑](#russian)

A shift-left security gate for CI/CD. One CLI that finds hardcoded secrets, runs
external scanners (`gosec` for SAST, `trivy` for SCA and container images),
normalizes everything into one finding schema, fails the build on a severity
threshold, and can ask an LLM to explain and fix the worst findings.

### Usage

```bash
sec-gate scan fs ./path                  # secrets + gosec + trivy fs
sec-gate scan image alpine:3.20          # trivy image
sec-gate scan fs . --fail-on high,critical --format markdown -o security-report.md
```

| Flag | Meaning |
|---|---|
| `--fail-on <sev>[,<sev>]` | Exit 1 if any finding is at or above the lowest listed severity (`high,critical` ≡ `high`). |
| `--format console\|json\|markdown` | Report format (default `console`). |
| `-o, --output <file>` | Write the report to a file instead of stdout. |
| `--webhook-url <url>` | POST aggregate metrics (counts by severity and category, no finding details). |
| `--require-tools` | Exit 2 if `trivy` (or `gosec`, for Go modules) is missing instead of skipping it. Checked before scanning starts. |
| `--ai-explain` | Add LLM explanations and fixes to CRITICAL/HIGH findings. |

**Exit codes:** `0` pass · `1` quality gate failed · `2` usage or runtime error.
Status and warnings go to stderr, so `--format json > out.json` stays clean.

### What it scans

- **Secrets** (built in): regexes for AWS keys, GitHub tokens, Telegram bot tokens,
  private keys and bearer tokens, plus a Shannon-entropy check for unknown API keys.
  Skips `.git`, `node_modules`, `vendor`, binaries, files over 1 MiB and lockfiles.
  Append `sec-gate:ignore` to a line to suppress findings on it.
- **SAST**: `gosec` (needs a `go.mod` in the target).
- **SCA / containers**: `trivy` (vulnerability scanner only; secrets are covered above).

A missing `trivy` or `gosec` prints a warning and is skipped, so **by default a
skipped scanner does not fail the gate**. Pass `--require-tools` in CI to turn a
missing binary into exit 2. (`gosec` is only required when the target has a
`go.mod`; non-Go projects aren't penalized.) Any other scanner failure (for
example a Trivy DB download error) aborts with exit 2.

### AI remediation

```bash
export LLM_API_URL=https://api.openai.com/v1   # base URL or full /chat/completions URL
export LLM_API_KEY=...
export LLM_MODEL=gpt-4o-mini                   # optional
sec-gate scan fs . --ai-explain
```

- Works with any OpenAI-compatible endpoint. `https` is required except for localhost.
- Secret values are masked before anything is sent, but prompts still include file
  paths, rule names and code snippets from your project. Use an endpoint you trust.
- At most 25 CRITICAL/HIGH findings are sent per run. AI failures only warn and
  never change the gate result.

### Docker

```bash
docker build -t sec-gate .                        # slim: sec-gate + trivy
docker build --target full -t sec-gate:full .     # + gosec and the Go toolchain

docker run --rm -v "$PWD:/workspace:ro" sec-gate:full scan fs /workspace --fail-on high
```

The image runs as a non-root user (uid 10001). Mount a volume at
`/home/secgate/.cache` to reuse Trivy's vulnerability database between runs.

### CI

`.github/workflows/ci.yml` runs gofmt, vet and race-enabled tests, then builds the
`full` image and scans this repository with itself, publishing the Markdown report
to the job summary and as an artifact.

### Development

```bash
go test -race ./...
go build -o sec-gate .
```

Layout: `cmd/` (Cobra commands) · `internal/models` (unified `Finding`) ·
`internal/scanners` (secrets, trivy, gosec) · `internal/ai` (LLM advisor) ·
`internal/reporter` (console, JSON, Markdown, webhook).

[↑ Back to top](#sec-gate)
