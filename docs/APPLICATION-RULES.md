# Назначения приложений · 2.2B.2

Правило задаёт основной маршрут всего дерева приложения. Его можно создать до установки программы. Команды `app` читают и изменяют профиль. Они не запускают приложение, не проверяют файл по указанному пути и не включают сетевую защиту.

## Пример в отдельном профиле

Из корня репозитория в Bash выполните блок целиком. Оба каталога XDG существуют только для этой оболочки. Сам профиль остаётся во временном каталоге, путь покажет `config init`.

```bash
cargo build --locked --offline --bin ng-linux
(
  set -e
  root=$(mktemp -d)
  export XDG_CONFIG_HOME="$root/config" XDG_STATE_HOME="$root/state"
  ng=target/debug/ng-linux
  "$ng" config init
  for route in Germany USA France Netherlands; do
    "$ng" route add "$route"
  done
  "$ng" app add Chrome   --route Germany     --path /opt/test/chrome
  "$ng" app add Firefox  --route USA         --path /opt/test/firefox
  "$ng" app add VSCode   --route Germany     --path /opt/test/code
  "$ng" app add Git      --route USA         --path /opt/test/git
  "$ng" app add Telegram --route Netherlands --path /opt/test/telegram
  "$ng" app list
  "$ng" app list --route Germany
  "$ng" route rename Germany Europe
  "$ng" app list --route Europe --json
  "$ng" app set Chrome --route France
  "$ng" route disable France
  "$ng" app show Chrome --json
  # Три ожидаемых отказа
  if "$ng" route remove France; then exit 1; fi
  if "$ng" app add Test --route USA --path /opt/test/chrome; then exit 1; fi
  if "$ng" app set Chrome --route Unknown; then exit 1; fi
  "$ng" app validate --json
  "$ng" app list --json
)
```

Вывод `app list` после пяти добавлений

```text
#1 Chrome · Linux /opt/test/chrome → #1 Germany · правило включено · маршрут включён · ProcessTree
#2 Firefox · Linux /opt/test/firefox → #2 USA · правило включено · маршрут включён · ProcessTree
#3 VSCode · Linux /opt/test/code → #1 Germany · правило включено · маршрут включён · ProcessTree
#4 Git · Linux /opt/test/git → #2 USA · правило включено · маршрут включён · ProcessTree
#5 Telegram · Linux /opt/test/telegram → #4 Netherlands · правило включено · маршрут включён · ProcessTree
Ревизия 10. Показано 5. Ошибок конфигурации нет. Идентичность не проверена, применение неизвестно.
```

Фильтр Germany возвращает Chrome и VSCode. После переименования обе строки ссылаются на Europe с тем же ID 1. При переносе Chrome меняется только его правило. После отключения France команда `app show Chrome --json` выдаёт

```json
{"application_state":"Unknown","desired":{"RouteDisabled":3},"enabled":true,"errors":[],"id":1,"identity":"unverified","name":"Chrome","observed":"Unknown","revision":13,"route_enabled":false,"route_id":3,"route_name":"France","scope":"ProcessTree","selector":{"path":"/opt/test/chrome","platform":"Linux"}}
```

Вывод трёх отказов в stderr и последующей проверки в stdout

```text
ng-linux: Маршрут используется правилом приложения
ng-linux: Селектор приложения уже используется
ng-linux: Маршрут не найден
{"applications":5,"errors":[],"revision":13,"valid":true}
```

## Команды

| После `ng-linux app` | Результат |
|---|---|
| `--help` | Справка без открытия профиля |
| `add NAME --route ROUTE --path PATH` | Создать включённое правило. Допустим обратный порядок двух флагов |
| `list [--route ROUTE] [--json]` | Список всех назначений или назначений одного маршрута, включая отключённые |
| `show NAME [--json]` | Одна запись |
| `rename NAME NEW` | Изменить только отображаемое имя |
| `set NAME --route ROUTE` | Заменить ссылку на маршрут |
| `disable NAME --confirm` и `enable NAME` | Сохранить запись и переключить её активность |
| `remove NAME --confirm` | Удалить запись и её правило. Повторное создание получает новый ID |
| `validate [--json]` | Проверить весь профиль, включая ссылки и дубликаты |

Для имён с пробелами используйте кавычки. Поиск точный. Как у маршрутов, допустимы 1–128 символов Unicode без краевых пробелов и управляющих знаков. Повторы имён в одном списке проверяются в нижнем регистре без нормализации. JSON списка содержит `revision` и `applications`. При успехе `errors` пуст. Ошибка команды `app` с конечным `--json` возвращает объект с массивом `errors` в stderr. Код 2 означает неверный синтаксис, 1 — ошибку проверки, чтения или записи.

## Данные и ограничения селектора

В [TOML v2](CONFIGURATION.md) у каждого приложения один устойчивый `ApplicationId` и одно правило. Маршрут хранится по числу `route_id`. Первое число в строке списка относится к приложению, второе к маршруту. Пространства ID независимы. В приведённом примере заголовок содержит `version = 2`, `revision = 13`, `next_id = 5` и `next_app_id = 6`. Фрагмент файла для Chrome

```toml
[[applications]]
id = 1
name = "Chrome"

[applications.selector]
platform = "Linux"
path = "/opt/test/chrome"

[applications.rule]
route_id = 3
scope = "ProcessTree"
enabled = true
```

- Поддерживается только абсолютный путь Linux в UTF-8 до 4095 байт с компонентами до 255 байт. Для этого этапа выбрано подмножество имён файлов из букв, чисел и `._+-@`. Разделитель — один `/`. Пустые компоненты, `.`, `..`, пробелы, аргументы и подстановки недопустимы. Команд, сценариев и окружения в схеме нет.
- Один точный селектор резервируется одной записью даже после отключения. Разные пути могут обозначать один файл. Ссылки и идентичность исполняемого файла здесь не разрешаются. `unverified` допустим и для отсутствующей программы. Перед реальным запуском платформенный адаптер должен независимо проверить файл, владельца и принадлежность дерева. Windows и macOS потребуют собственных вариантов Selector и проверок.
- Весь профиль ограничен 1 МиБ, резервная копия 2 МиБ. Отдельного фиксированного числа правил нет. Счётчики проверяются до публикации. Повтор того же значения сохраняет ревизию. Ссылка даже отключённого правила препятствует удалению маршрута до изменения ссылки или удаления записи.

## Миграция и восстановление

Строгий декодер v1 переносит в память маршруты, ссылки на серверы, `settings`, индивидуальные интервалы, ревизию и прежний счётчик без изменений. Список приложений пуст, `next_app_id = 1`. Просмотр возвращает представление v2. Чтение, проверка и правка без изменений оставляют файл v1 побайтно прежним.

Первая содержательная правка под блокировкой записывает в `backup.toml` предыдущие логические настройки в представлении v2 с новыми границами обоих ID и ревизии. Только затем заменяется основной файл. Копия хранит один шаг. Команда `config restore --confirm` принимает также копию v1, возвращает настройки в формате v2, увеличивает ревизию и сохраняет достигнутые границы ID. При повреждении основного файла сохраняются его байты. Неизвестная версия останавливает операцию. История v1 остаётся отдельной диагностикой. Старый CLI v1 отвергает новые настройки и копию. Перед обновлением сохраните отдельный комплект исходных файлов, если потребуется вернуться к старому CLI. Не редактируйте один профиль из двух версий.

## Приоритет и живые деревья

В [Policy](../crates/guardian/src/policy.rs) пользовательский `App::TreeRoot(id)` выбирает правило для самостоятельного управляемого корня. Git отдельным корнем получает USA. Git как потомок VSCode сохраняет Germany даже после выхода VSCode. У двух запусков Git общий ID правила и разные `Group::Tree(ProcessId)`. Для прежних обязательных правил, включая `App::Custom`, конфликт маршрутов по-прежнему даёт `Block::Conflict`. Неизвестное назначение потенциально защищённого дерева, неконтролируемый запуск и неоднозначность не дают Direct. Эти свойства проверены на доменной модели.

[Библиотека](../crates/guardian-config/src/applications.rs) даёт GUI методы `Config::application`, `application_view`, `application_views(Some(route))` или `None`, `validate`, `assignment` и `rule_diff`. Разница по ID содержит записи до и после, включая добавления, переименования и удаления. Правки проходят через `Change::Application(AppChange::…)`, `Config::changed` и `Store::update(Some(revision), change)`. При Conflict перечитайте профиль. `ApplicationId::core_app` и `Route::core_id` связывают идентификаторы с ядром.

| Уровень | Значение |
|---|---|
| Configured | Сохранённое правило с маршрутом, областью и флагом. После удаления отсутствует |
| Desired | Strict с ID основного маршрута, RouteDisabled с сохранённым ID, RuleDisabled либо Removed. Автоматического Direct или резерва нет |
| Observed | Unknown либо наблюдаемый маршрут конкретного дерева от внешнего источника. CLI такого источника пока не имеет |

Для каждого живого экземпляра вызывающий код отдельно передаёт наблюдение. Совпадение даёт Matches только для назначения. При расхождении, отключении или удалении PendingControlledRestart означает ожидание управляемого перезапуска. При отсутствии наблюдения результат Unknown. Ни один из статусов не подтверждает работу транспорта или Guard. Прежняя живая привязка остаётся в силе до контролируемого завершения или отдельно подтверждённой смены. PID, поколения, сеанс, Binding, данные cgroup и сетевые подтверждения в правило не входят.

[ConfiguredSupervisor](CONFIGURED-SUPERVISOR.md) читает новую ревизию и показывает разницу при reload. Он управляет лишь собственными Engine. В [ApplicationManager](APPLICATION-MANAGEMENT.md) сохранённое правило используется для доверенного дерева в одноразовой VM. Произвольный запуск, динамический перенос и [Failover](FAILOVER-DESIGN.md) отсутствуют.
