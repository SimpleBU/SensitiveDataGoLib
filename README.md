# sdd — библиотека детекции чувствительных данных в API (SDD Engine)

Go-библиотека, которая находит поля API, где может проходить чувствительная
информация (персональные данные, токены, платёжные данные), тремя независимыми
способами:

- **L1** — по имени поля/параметра (`email`, `cardNumber`, `assignee`)
- **L2** — по контексту endpoint (путь `/users/…`, класс `IdentityController`, импорты)
- **L3** — по значению данных (константы кода; контракт готов к runtime-сэмплам)

Это переиспользуемый пакет, а не сервис: вокруг него строятся CLI, REST-сервис
и любые другие потребители. Библиотека **не считает** confidence и риск — она
только собирает доказательства (`matched_rules`, `context_signals`,
`risk_attributes`) и отдаёт их в структурированном виде внешним системам.

## Структура

| Пакет | Назначение |
|-------|-----------|
| `engine` | Ядро детекции: `Scan(inv, set) → Report` — чистая функция без I/O; post-check алгоритмы (Луна, ИНН, СНИЛС, IBAN, публичный IPv4) |
| `model` | Контракты входа/выхода: `Inventory`, `Endpoint`, `Field`, `Finding`, `Report` |
| `rules` | Загрузка правил: интерфейс `Loader`, `FileLoader`, `LiveSet` (горячая перезагрузка), ReDoS-guard |
| `parser` | Адаптеры входных форматов: `route_candidates` JSON → `model.Inventory` |
| `cmd/sdd` | CLI — тонкий потребитель библиотеки |

## Установка

```
go get github.com/SimpleBU/SensitiveDataGoLib
```

## Минимальный пример

```go
package main

import (
    "fmt"

    "github.com/SimpleBU/SensitiveDataGoLib/engine"
    "github.com/SimpleBU/SensitiveDataGoLib/model"
    "github.com/SimpleBU/SensitiveDataGoLib/rules"
)

func main() {
    // Правила подаются снаружи в рантайме — каталог с yaml-файлами.
    set, err := rules.NewFileLoader("/etc/sdd/rules").Load()
    if err != nil {
        panic(err)
    }

    inv := &model.Inventory{
        Endpoints: []model.Endpoint{{
            Method: "GET",
            Path:   "/v1/users/{id}",
            ResponseFields: []model.Field{
                {Name: "email", In: "body", JSONPath: "$.email"},
            },
        }},
    }

    rep := engine.Scan(inv, set)
    for _, f := range rep.Findings {
        fmt.Println(f.Category, f.Endpoint.Path, f.MatchedRules)
    }
}
```

Полный пример — `engine/example_test.go`.

## Горячая перезагрузка правил (долгоживущие процессы)

```go
live, err := rules.NewLiveSet(rules.NewFileLoader("/etc/sdd/rules"))
// ...
rep := engine.Scan(inv, live.Current())
// по сигналу/таймеру:
if err := live.Reload(); err != nil {
    log.Printf("правила не перезагружены, действует старый набор: %v", err)
}
```

`Reload` атомарен: при ошибке загрузки старый набор остаётся активным.

## Свой источник правил

`rules.Loader` — точка расширения. БД, git, HTTP — любая реализация снаружи:

```go
type Loader interface {
    Load() (*rules.Set, error)
}
```

Реализуйте `Load`, соберите `[]*rules.Rule` (каждое правило — `Compile()`),
посчитайте `Version` — и передавайте в `NewLiveSet`.

## Правила

Правила — YAML-файлы, подаются библиотеке в рантайме как конфигурация.
**Продакшен-набор правил в этом репозитории не хранится и в бинарник не
встраивается** — это архитектурное требование безопасности. В
`testdata/fixtures/rules-minimal/` лежит только маленький синтетический набор
для тестов.

Формат правила:

```yaml
- id: pii.email.name
  category: PII_DIRECT           # AUTH | PAYMENT | HEALTH | PII_DIRECT | DYNAMIC | FINANCIAL | PII_INDIRECT | BUSINESS | METADATA
  target: [param_name, body_field, response_field]   # + header | path | class_name | import | value
  pattern: '(?i)^(email|user_email)$'
  post_check: "алгоритм Луна"    # только для target: value — обязательная программная валидация
  sets_attribute: is_admin_path  # вместо категории: проставить признак endpoint
  enabled: true                  # по умолчанию true
  description: "..."
```

Гарантии загрузчика:

- Regex — только стандартный `regexp` (RE2, линейное время); паттерны с
  вложенными неограниченными повторами (`(a+)+$`) отклоняются guard-ом
- Ошибка одного правила не роняет набор — правило попадает в `Set.Skipped`
  с файлом, id и причиной
- `Set.Version` — детерминированный SHA-256 hash содержимого файлов (12 символов),
  попадает в каждую находку
- Кириллица в паттернах (`фио`, `инн`, `снилс`) работает корректно

## Безопасность контракта находки

- `Finding` не содержит текст regex-паттерна — только id правил
- Сырые значения не сохраняются: для L3 — маскированный фрагмент (`iv***@ex***.com`)
- `finding_id` — детерминированный hash полей находки, не инкрементный счётчик

## CLI

```
go build ./cmd/sdd

sdd scan  -input inventory.json -rules /etc/sdd/rules [-format json|summary] [-out report.json]
sdd rules -rules /etc/sdd/rules     # валидация набора правил
```

## Тесты

```
go test ./...          # работает без продакшен-правил (синтетические фикстуры)
go test -bench . ./engine
```

Golden-тест на реальном наборе — опциональный, через переменные окружения:

```
SDD_ACCEPTANCE_RULES_DIR=/path/to/rules \
SDD_ACCEPTANCE_INVENTORY=/path/to/inventory.json \
SDD_ACCEPTANCE_GOLDEN=/path/to/golden-ids.txt \
go test ./engine -run TestAcceptanceGolden -v
```

Без переменных тест пропускается — `go test ./...` работает у любого
контрибьютора без доступа к продакшен-правилам.

## Что библиотека не делает (по дизайну)

- Не считает confidence и risk score — это внешние системы
- Не хранит находки, не делает REST API / UI / SARIF / CSV
- Не собирает runtime-трафик — L3 этап 2 принимает сэмплы (`model.Sample`)
  от внешней системы через тот же входной контракт
