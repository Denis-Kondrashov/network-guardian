# Проверки Network Guardian

<a id="configuration"></a>
## 2.2A.5 · Постоянная конфигурация · 24 декабря 2026

В debug, release и с `--test-threads=1` прошёл **221 из 221**. Сравнение списков `--list` с `7f96699` по именам и количеству вхождений сохранило все 196 прежних тестов. Добавлено 25.

- [16 контрактных проверок](../crates/guardian-config/tests/config.rs) охватывают создание и повторную инициализацию, продолжение после прерванной записи снимка, сериализацию, 128 маршрутов, Unicode, идентичность, исчерпание ID, ссылки, интервалы Core, конфликт ревизий, историю, повреждения, версию и восстановление. [Один модульный тест](../crates/guardian-config/src/files.rs) вводит ошибку между синхронизацией временного файла и rename.
- [8 интеграционных проверок CLI](../crates/guardian-linux/tests/config_cli.rs) запускают процессы с отдельными HOME и XDG. Проверены два писателя, перепроверка ID и параметров в новых процессах, удаление, повреждение и откат, JSON, ошибки, права файлов, отказ в записи, ссылки и запрет размещения в рабочей копии.
- В отдельном [сценарии](../README.md#routes) сопоставлены ID из JSON до и после вызовов и из файла TOML. Germany → Europe сохранил 1. USA с ID 2 получил 2–30 с и стабильность 15 с при выключенном автовосстановлении. France с ID 3 отключён. Версия 1, ревизия 10. Снимок остался пустым для ревизии 1, `observed=unknown`.
- Прошли fmt, metadata, tree, check, Clippy с запретом предупреждений, build, `bash scripts/check.sh` с [проверкой графа](../scripts/approved-cargo-tree.txt), 70 дополнительными TCP-сценариями и тремя демонстрациями. Повторены обе демонстрации Linux в текстовом и JSON-режимах, каждый запуск собрал четыре статуса и оставил ноль ресурсов. Проверки TCP используют только loopback.

В отдельной проверке удержание блокировки привело к отказу через 3,02 с с кодом 1 без изменения файла. При направлении `config show` в `/dev/full` получен код 1 и сообщение в stderr. Пример TOML в документации совпал с файлом прогона побайтово.

В первом прогоне пустой каталог `.git` в предке временных данных ошибочно считался рабочей копией. Исправлено распознавание по файлу `.git` или `.git/HEAD`. Поведение после физического отключения питания, сетевые ФС, Windows, macOS, реальный транспорт и VM в этом этапе не проверялись.

<a id="linux-supervisor"></a>
## 2.2A.4 · Linux Engine Supervisor · 23 декабря 2026

В debug, release и с `--test-threads=1` прошли **196 из 196**. Сравнение списков по именам с `5bb7a21` сохранило 171 прежний тест. Добавлено 25.

- [Контракты EngineRuntime](../crates/guardian/tests/engine_runtime.rs) и [модульный тест](../crates/guardian/src/runtime/route/engine.rs) дают 7 проверок. Виртуальные часы проверяют все интервалы до 60 секунд и предел, короткие запуски, стабильность, отказ до получения Child, отмену таймера, истечение Work, устаревшее поколение и переполнение.
- Четыре модульные проверки [канала наблюдения](../crates/guardian-linux/src/supervisor/watch.rs) и [исполнителя](../crates/guardian-linux/src/supervisor/slot.rs) намеренно пропускают пробуждения, повторяют события, разрывают канал и доставляют результат после срока. При потере читателя живой Child повторно подтверждён, после его завершения адресная проверка обнаружила потерю.
- [Десять сценариев Supervisor](../crates/guardian-linux/tests/supervisor.rs) включают одновременную потерю A и B, отдельный отказ C, команды соседа во время восстановления, остановку при задержанной фабрике, Restart, повторный Stop, ручное отключение, отказы и панику фабрики, ограничение очереди, четвёртый маршрут и уборку. [Три теста CLI](../crates/guardian-linux/tests/supervise_cli.rs) проверяют таблицу, поток событий, аргументы, коды возврата, отсутствие оставшихся процессов и ошибку записи в `/dev/full`. [Один изолированный тест](../crates/guardian-linux/tests/supervisor_usage.rs) измеряет простой и шесть замен A.
- Форматирование, metadata, tree, check, Clippy с `-D warnings`, сборка и [check.sh](../scripts/check.sh) пройдены. Скрипт сохранил 10 × 7 дополнительных TCP-проверок и теперь запускает три демонстрации. [stress.sh](../scripts/stress.sh) прошёл 100 × 7 TCP-проверок и 20 серий с задержанным исполнителем. [concurrency.sh](../scripts/concurrency.sh) также выполнен отдельно, ещё 20 серий. Для прежних тестов использован loopback. Новое демо сети не требует.

### Измерения Supervisor

Пять запусков release с разбором JSON Lines дали медиану **187 мкс** от зафиксированного EOF до подтверждения выхода Child (75–367 мкс), **11 мкс** на передачу подтверждённой потери в Runtime с уборкой записи (10–20 мкс) и **1001 мс** от обработки потери до подтверждения нового процесса (1000–1002 мс). Учитывается задержка в одну секунду. Время измерено монотонными часами между событиями программы. EOF и время ожидания планировщика влияют на результат. Точное время смерти в ядре не измерялось. Все запуски проверили четыре статуса, неизменность B и C и отсутствие оставшихся помощников.

В отдельном тесте release с тремя активными Engine сумма времени CPU родительских потоков по `/proc/self/task/*/schedstat` выросла на 278 992 нс за 1,602 с. Это около **0,017%** одного ядра на коротком интервале с учётом самого измерения. Фоновых потоков Supervisor четыре, один диспетчер и три читателя. В тестовом процессе счётчики потоков составили 2 → 6 → 2, дескрипторов 4 → 10 → 4. Первоначально при выходе оставался краткий промежуток до окончания читателя. Теперь диспетчер хранит дескрипторы потоков до join, тест проверяет возврат к исходному числу.

RSS родительского процесса составлял 3156 КиБ до запуска, 3480 КиБ в начале наблюдения и 3620 КиБ после каждой из шести последовательных замен A. Зафиксированный VmHWM составил 3624 КиБ. Это показания для данного запуска с тестовой обвязкой, без суммарной памяти потомков. Долговременная стабильность, масштабирование и нагрузка настоящего Xray не измерялись.

```bash
cargo test -p guardian --locked --offline --test engine_runtime
cargo test -p guardian-linux --locked --offline --lib --test supervisor --test supervise_cli
cargo test -p guardian-linux --release --locked --offline --test supervisor_usage -- --nocapture
cargo run --release --locked --offline --bin ng-linux -- supervise --json
```

<a id="linux-observer"></a>
## 2.2A.3 · собственные процессы Linux и CLI · 23 декабря 2026

Результат **171 из 171** в debug, release и с `--test-threads=1`. Поимённое сравнение списков `--list` с `1ba537e` сохранило все 154 теста. Добавлено 17.

- [Три модульных теста](../crates/guardian-linux/src/observer.rs) проверяют разбор stat, несовпадение времени старта, ошибки получения статуса и чтения, неопределённость при сверке. Ошибки и повторное использование PID поданы синтетически.
- [Девять контрактных и процессных тестов](../crates/guardian-linux/tests/observer.rs) проверяют реальные запуски, точное владение, блокировку остановки при оставшейся ссылке, потерю ответа и повторный Inspect, истечение срока, ранний выход с кодом 2 и частичный запуск. Исправлен приём запоздалого завершения по ещё ожидающему Stop после начала работ нового поколения. Для старой записи проверена последующая адресная сверка.
- [Четыре теста CLI](../crates/guardian-linux/tests/linux_cli.rs) проверяют команды и коды выхода, таблицы A/B/C, отсутствие оставшихся процессов, JSON и сбой вывода в `/dev/full`. [Отдельный тест](../crates/guardian-linux/tests/repeated_demo.rs) повторяет сценарий в одном процессе, затем прерывает вывод с тремя живыми Child и проверяет их уборку и возврат числа дескрипторов.
- Пройдены форматирование, metadata, tree, check, Clippy с `-D warnings`, сборка и [check.sh](../scripts/check.sh) с дополнительными 10 × 7 локальными TCP-проверками, `ng-sim` и `ng-linux`. Для прежних TCP-тестов нужен доступ к loopback. Демо Linux не создаёт сетевых соединений.

### Измерения 2.2A.3

В семи отдельных запусках release проверены разбор JSON, поколения, сохранность соседей и очистка. Медианы средних времён одного запуска составили 4,09 мкс на регистрацию, 18,39 мкс на наблюдение и 0,50 мкс на сверку с применением. В каждом запуске 4 регистрации и 8 наблюдений с применением, поровну живых и завершённых Child. Время создания процессов, ожидания, контрольных опросов для таблицы и вывода не входит.

В отдельном release-тесте RSS родительского тестового процесса после пяти последовательных демонстраций составил 3180, 3188, 3188, 3188 и 3188 КиБ. Число записей в `/proc/self/fd` при измерении оставалось равным 4, включая дескриптор обхода. Рост после прогрева не наблюдался. Серия короткая, не измеряет пик суммарной памяти с потомками и не доказывает отсутствие утечек при длительной работе. [Команды и методика](LINUX-RESOURCE-OBSERVER.md).

<a id="linux-inventory"></a>
## 2.2A.2 · реестр ресурсов Linux · 23 декабря 2026

Во всех трёх режимах прошли **154 из 154**. Списки сверены по именам с исходными 132 тестами `c5bf43a`. Новые 22 включают модульный тест переполнения и [21 контрактный тест](../crates/guardian-linux/tests/inventory.rs).

- Проверены регистрация и конфликт ID, уникальность транспорта, области владения, выход корня и повтор PID, смена поколений, общий движок при Stop, потеря ответа и изоляция соседей. Сценарии используют Work и GuardStatus из Coordinator.
- Воспроизведены и исправлены повторное использование старой операции на новой записи, ложное подтверждение при конфликтующем статусе, приём задержанного ответа группы и ошибочное отклонение адресной остановки движка предыдущего поколения. Отдельно проверены неполные и отрицательные эффекты, отсутствие сведений и истечение срока.
- Сценарий `scale_indexes_cover_many_routes_groups_and_repeated_reads` проверяет 64 маршрута, 128 групп, 4 096 ресурсов, два снимка и 1 000 дополнительных чтений одной записи. Отдельный запуск в release занял 0,02 с по отчёту тестового процесса. Это время сценария на данной машине без сборки, без гарантии производительности ОС.
- Блок проверки графа в [check.sh](../scripts/check.sh) на временных манифестах принял штатное направление и отклонил шесть вариантов. Проверены отсутствие связи, обратная связь, лишняя обычная, сборочная, тестовая и платформенная зависимости.

```bash
cargo test -p guardian-linux --locked --offline
bash scripts/check.sh
cargo test --workspace --all-features --locked --offline --release
cargo test --workspace --all-features --locked --offline -- --test-threads=1
```

Выполнены также отдельные fmt --check, metadata, tree, check всех целей, Clippy с `-D warnings`, build, полный debug, bash -n и ShellCheck. В check.sh дополнительно прошли 10 × 7 TCP и демо с нулём нарушений. Штатные тесты loopback выполнялись с обычными правами вне ограничивающей сокеты песочницы. [Область проверки](LINUX-RESOURCE-INVENTORY.md) ограничена переданными данными. Новых испытаний Linux, VM и лабораторной автоматизации не было.

<a id="guard-contracts"></a>
## 2.2A.1 · общие контракты Guard · 23 декабря 2026

**132 из 132** в debug, release и однопоточном debug. Список имён сравнен с тестами `0e45208` и исходным выводом Cargo. Все 105 сохранены. Добавлено 27 [проверок контракта](GUARD-CONTRACTS.md).

- [guard.rs](../crates/guardian/src/guard.rs) содержит два модульных теста. Они охватывают всю матрицу из 81 сочетания наблюдений и различают запрос, подтверждение политики и отзыв.
- [runtime/route.rs](../crates/guardian/src/runtime/route.rs) добавляет две регрессии на исчерпание ревизии и номера Work при отзыве. Подтверждены отсутствие переполнения и сохранность соседа.
- [tests/guard.rs](../crates/guardian/tests/guard.rs) содержит 23 сценария. Включены повтор и подмена результатов, предыдущий сеанс, чужая опись, потеря ответа, истечение срока, частичное подтверждение, ошибки и повторная сверка. Проверены две группы на одном маршруте, дерево после выхода родителя и повторного использования PID, адресная отмена, независимый транспорт, новый исполнитель, перезапуск и shutdown. Порядок событий в Service задают каналы и ручные часы.

Для повтора из корня выполните следующие команды.

```bash
cargo test --locked --offline --lib guard
cargo test --locked --offline --test guard
bash scripts/check.sh
cargo test --workspace --all-features --locked --offline --release
cargo test --workspace --all-features --locked --offline -- --test-threads=1
```

Пройдены также отдельные fmt и fmt --check, metadata, tree, check всех целей, Clippy с `-D warnings`, build и полный cargo test. В песочнице семи прежним тестам process_isolation было отказано в создании локальных сокетов. Повтор без этого ограничения прошёл с обычными правами. Полный check.sh повторил набор, 10 × 7 TCP-проверок и демо с 0 нарушений. Системная лаборатория и её Python-тесты в это задание не входили.

## Исторические результаты этапов 1–2.1B

До 2.2A.1 набор Rust содержал 105 тестов. [При переносе](AUDIT-TRANSFER.md) сохранены 96 прежних и добавлены 9 регрессий. [Аудит этапа 1.1](AUDIT-STAGE-1.1.md) даёт фактические результаты по профилям. Ниже сохранены результаты и имена всех 57 тестов базы. Семь тестов process_isolation используют общий модуль common и выполняют работу отложенного автомата через LocalEngine::drain. Проверки прежних результатов сохранены.

## Переносимость 2.1A.1 · 22 декабря 2026

На втором компьютере на `3d6a034` прошли 105 из 105 Rust-тестов в обоих профилях, 68 из 68 Python-тестов (19 lab, 18 observation, 19 evidence, 12 safety) и 70 дополнительных TCP-испытаний. Состав набора сохранился. Для повтора проверьте [локальное окружение](LAB.md#local-env), затем выполните из корня клона следующие команды.

```bash
git diff --check
python3 -B -m unittest discover -s scripts/lab -v
bash scripts/check.sh
```

Для повторения release отдельно выполните `cargo test --workspace --all-features --locked --offline --release`. Вложенный запуск two_controller входит в родительский тест.

[Полный системный опыт](AUDIT-PORTABILITY-2.1A.1.md) на VMware с KVM воспроизвёл все шесть сочетаний и десять циклов. Запрещённые попытки, кадры и доставки — 120 / 0 / 0. Доставлено 180 разрешённых сообщений. Одна намеренная IPv4 UDP дала коды 0 и 2 в двух режимах. Получено 627 кадров veth с нулём потерь ядра. Конкретные числа фоновых кадров и повторов SYN не служат порогами приёмки. Изменения только документации не требуют повторного системного опыта при подтверждённой неизменности кода.

## Этап 2.1A · 21 декабря 2026

База `b00025e` проверена перед правками. Обычный цикл 2.0 выполнен до и после изменений. Для Python пройдены исходные 19 тестов и 18 новых, итого 37. Команды из раздела 2.0 ниже остались прежними. Список 105 имён Rust до и после совпал, прошли 105 тестов и дополнительные 70 TCP-испытаний на каждом прогоне check.sh. Код Rust не менялся. Проверки модели и изолированные тесты Python работают без VM и внешней сети.

### Независимая повторная проверка

[Отчёт с ID опытов, доказательствами и границами приёмки](AUDIT-LAB-ACCEPTANCE.md). Для повтора на другом компьютере см. [подготовку KVM](LAB.md).

В `review/lab-acceptance` от `9c0de74` прошли 68 тестов Python. Сохранены исходные 37. В [test_evidence.py](../scripts/lab/test_evidence.py) добавлено 19 проверок воспроизведения на синтетических PCAP с пересчётом SHA256. В [test_safety.py](../scripts/lab/test_safety.py) добавлено 12 проверок управления и отказов на временных ресурсах.

| Что проверено | Примеры регрессий |
|---|---|
| Строгий режим, запрещённый SYN, границы фаз и завершение TCP | `test_baseline_and_strict_diagnostic`, `test_late_syn_from_previous_positive_cycle`, `test_measured_windows_bind_first_and_last_frame`, `test_clean_record_boundary_but_missing_last_ack` |
| Неполные данные, повтор и смешение | `test_missing_control_datagram_with_delivery`, `test_truncated_frame`, `test_foreign_management_marker`, `test_duplicate_result_key_cannot_hide_connected`, `test_incomplete_or_repeated_blocked_case_even_if_generator_agrees` |
| Подтверждение запуска, изоляции и источника DROP | `test_child_requires_reparenting`, `test_drop_must_match_attempt_source_port`, `test_unexpected_counter_increments`, `test_duplicate_leak_is_also_a_violation_in_normal_mode` |
| Гонки и владение | `test_control_does_not_report_off_while_start_holds_lock`, `test_qmp_path_match_but_no_live_lease`, `test_qmp_replaced_open_disk_cannot_receive_powerdown`, `test_replaced_fifo_is_never_unlinked`, `test_seed_replacement_is_preserved` |
| Прерывание и отказы записи | `test_signal_during_launch_uses_stop_before_recovery`, `test_observation_publish_failure_reclaims_only_trial`, `test_directory_sync_failure_after_publish`, `test_supervisor_requests_acpi_even_if_console_write_fails` |

Команды из раздела 2.0 прошли. Список из 105 тестов Rust совпал до и после исправлений, дополнительно пройдены 10 × 7 испытаний TCP. Расширенные серии нагрузочных тестов Rust в эту проверку не входили.

Два запуска `observe-test` прошли по десять циклов. Второй выполнен после исправления разбора повторяющихся ключей JSON. В каждом подтверждены 60 доставок до блока, 60 разрешённых при блоке и 60 после. Для 60 обычных и 60 дочерних запрещённых попыток нет кадров и доставок. Из 160 DROP на TCP приходится 80, из них 40 повторов SYN по приращениям, остальные 80 приходятся на UDP и DNS. В последнем опыте на veth записаны все 625 кадров, в том числе 480 TCP, 121 UDP, 6 ARP и 18 ICMPv6. Проверены финальные ACK. Сбои SSH дали 124 и 255 с подтверждением уборки. VM выключена, исходные диски совпали по SHA256.

Сохранённый архив и оба новых опыта повторно дали 0 и 2. Код 2 относится к единственной предусмотренной датаграмме фазы `leak`. На временных копиях с пересчитанными суммами запрещённый и запоздалый SYN дали код 2. Потеря контрольной датаграммы, усечённый кадр, неизвестный EtherType, чужой маркер и повтор ключа дали код 1. Подробности измерений и различия форматов приведены в [LAB.md](LAB.md).

### Первоначальная приёмка наблюдения

Запуск из корня — `scripts/lab/lab observe-test` на выключенной VM. [Устройство и проверка записей](LAB.md). Сравниваются первый пакет TCP (SYN) либо одна датаграмма и сообщение получателя. Служебный TCP-обмен считается отдельно. Десять циклов на одних адресах и интерфейсах. Для каждой строки в фазе блока было десять попыток обычного процесса и десять попыток потомка после выхода родителя.

| Семейство и транспорт | До блока | Попыток при блоке | Ожидалось / дошло на veth | Срабатываний drop | Доставлено при блоке | Контроль при блоке | После снятия |
|---|---:|---:|---:|---:|---:|---:|---:|
| IPv4 TCP | 10/10 | 20 | 0/0 | 40 | 0 | 10/10 | 10/10 |
| IPv4 UDP | 10/10 | 20 | 0/0 | 20 | 0 | 10/10 | 10/10 |
| IPv4 DNS A | 10/10 | 20 | 0/0 | 20 | 0 | 10/10 | 10/10 |
| IPv6 TCP | 10/10 | 20 | 0/0 | 40 | 0 | 10/10 | 10/10 |
| IPv6 UDP | 10/10 | 20 | 0/0 | 20 | 0 | 10/10 | 10/10 |
| IPv6 DNS AAAA | 10/10 | 20 | 0/0 | 20 | 0 | 10/10 | 10/10 |

- В каждой положительной группе 10 из 10 первых пакетов и 10 из 10 доставок. Для 40 заблокированных connect с ожиданием 1,35 с из приращений счётчиков выведены 40 первых SYN и 40 повторных. Счётчик SYN сверялся со всеми TCP-drop, суммировать их нельзя. При 80 заблокированных sendto получены EPERM и 80 срабатываний правил. В исходном опыте порт проверялся по плану, журналам и захвату. Правила DROP различали назначение, семейство и транспорт. Раздельные счётчики по исходному порту добавлены при повторной проверке.
- Получено 180 обычных сообщений и ровно одна намеренная передача IPv4 UDP. Счётчик узкого исключения равен 1. Пакет и сообщение совпали по идентификатору и содержимому. Строгий повтор анализа с `--require-zero` дал VIOLATION и код 2.
- Приёмник и tcpdump запущены до первого отправителя. На veth фильтр получил 624 кадра. Все 624 кадра записаны, потерь в ядре нет. Из них 6 ARP и 17 ICMPv6. Отдельный пересчёт через tcpdump -r подтвердил 480 кадров TCP (включая 60 начальных SYN), 60 запросов DNS и 61 другую датаграмму. На QEMU подтверждены 392 входящих и 574 исходящих TCP-сегмента SSH с данными, а также 12 отдельных маркеров. Зафиксированы 153 отказа ENETUNREACH в сети отправителя. Тестовых адресов или меток нагрузки на управляющем адаптере не обнаружено.
- Во всех 10 блоках успешны SSH и QMP. Независимые аварийные прогоны с живыми правилами, приёмником и захватом дали код 124 при тайм-ауте и 255 при обрыве клиента SSH. Перед удалением пространств внутри гостя проверяется снятие таблицы и отсутствие рабочих процессов. Дополнительное подключение проверяет подтверждение уборки. После штатного выключения удалён только временный слой. SHA256 рабочего диска и lab-ready совпали с исходными для опыта.
- При проверке исходной версии 2.0 длинная `lab ssh` не помешала ACPI. Сама подготовка, сборка и другие действия под общей блокировкой могли мешать stop. В 2.1A status и stop используют атомарные записи и аутентификацию живого QMP даже при занятом flock. Добавлены уборка временного файла неудачной записи и синхронизация каталога.
- Новые регрессии охватывают неподдерживаемый QEMU, неготовность, повреждение PCAP, потерю и неполную запись кадров, сбой диска, предел времени и объёма, пропуск попытки, счётчика или SYN, повторы SYN, контроль идентичности слоя и отказ при нарушении. Ошибки запуска в закрытом профиле исправлены отдельной статической сетевой конфигурацией и валидной схемой NoCloud с сохранением ключа.
- Повторный замер после завершения cloud-init и готовности служб в обычном режиме. CPU QEMU за четыре интервала по 30 с составил 15,53%, 15,13%, 15,23% и 15,60% одного логического процессора. Среднее 15,37% против предыдущих 15,2% за 20 с. RSS 773 468–773 540 КиБ. В госте vmstat за четыре интервала показал 100% idle с округлением, нулевой swap и небольшую фоновую запись. На диске хоста оставалось около 22,43 ГиБ. Причину фоновой нагрузки QEMU этот опыт не устанавливает.

Охват ограничен парой veth в заранее подготовленных пространствах. Тестируемое ограничение задаёт сам стенд. Выводов о защите приложений при обходном запуске и о внешних маршрутах нет.

## Дополнение 2.0 · 21 декабря 2026

Из корня репозитория выполнены следующие проверки

```bash
for script in scripts/*.sh scripts/lab/lab; do bash -n "$script" || exit 1; done
shellcheck scripts/*.sh scripts/lab/lab
python3 -B -m unittest discover -s scripts/lab -v
cargo test --workspace --all-features --locked --offline -- --list
bash scripts/check.sh
git diff --check
```

19 проверок автоматизации используют отдельные временные каталоги, тестовые данные, qemu-img с миниатюрной синтетической базой и локальный сокет. VM и скачивание для них не нужны. Проверены выбор свободного порта при занятом, адрес и PID слушателя, старый и чужой PID, блокировки, права, недопустимые пути и ссылки, подпись и имя в описи, повреждение копии, резерв диска, разбор ssh-keyscan, несовпадение отпечатка и сборки, сохранность старого бинарника, вывод demo и явное подтверждение отката.

Все 105 имён совпали с принятой базой d071b1a. Штатный цикл прошёл со всеми 105 тестами и ещё 10 × 7 TCP. Внутренний дочерний запуск two_controller учитывается в составе родительского теста. Отдельная [приёмка KVM](LAB.md) включает проверку SSH, доставку, повторный старт и откат. Стресс-серии 1.1 ниже относятся к прежним прогонам. На этапе 2.0 Rust не менялся.

## Исходная серия на review/stage-1

Полный запуск из корня — `bash scripts/check.sh`. В основном наборе 57 тестов прошли в debug и release, 0 упали, 0 пропущены. Далее семь процессных тестов прошли по 10 дополнительных раз в обычном цикле и по 100 в `bash scripts/stress.sh` (release). В таблицах имена интеграционных тестов из `crates/guardian/tests/`.

## Подтверждение сохранения TCP

| Сценарий | Тест в process_isolation.rs | Статус |
|---|---|---|
| Авария A и работа B по прежнему TCP | `b_keeps_its_tcp_session_while_a_recovers` | проверено |
| Авария B и работа A по прежнему TCP | `a_keeps_its_tcp_session_while_b_recovers` | проверено |

Отдельный запуск с выводом PID, сокетов и счётчиков доступен через `cargo test --locked --offline --test process_isolation -- --nocapture`.

Каждый тест запускает двух или трёх собственных работников из `CARGO_BIN_EXE_ng-sim`. Каждый слушает `127.0.0.1:0`, передаёт метку готовности и порт по каналу stdout, принимает одно соединение и закрывает слушающий сокет. На тест отведено 12 секунд. Ожидания готовности, приёма, ввода-вывода и завершения ограничены. Готовность подтверждается данными. Завершение и освобождение процесса проверяются через Child, try_wait и wait. На случай ошибки предусмотрена очистка в Drop.

1. По одному открытому соединению с каждым работником передаётся сообщение № 1.
2. Тест аварийно завершает только A по его Child, подтверждает завершение сигналом и EOF или сброс старой сессии. Модель блокирует A. До запуска восстановления B отвечает на № 2.
3. После срабатывания таймера тот же координатор, что используется в демо, запускает новый A. До подтверждения его готовности B отвечает на № 3.
4. Новый A получает другую сессию с началом нумерации с 1. После подтверждения A оба соединения передают данные. Исходный B отвечает на № 4.

Уцелевший поток хранится в одной неизменяемой переменной. Обмен получает только ссылку на неё. Работник сам проверяет следующий номер. Каждый ответ сверяется по номеру, PID и портам. Сравниваются файловый дескриптор, обе конечные точки, живой Child и весь снимок маршрута, включая поколение, ресурсы, число запусков и восстановлений. Вторая проверка меняет роли местами.

Пример целевого прогона во время аудита. PID A сменился с 17819 на 17836, поколение с 1 на 2. B сохранил PID 17824, дескриптор 6 и соединение `127.0.0.1:55578 → 127.0.0.1:34185`. Ответы 1, 2, 3, 4, запуск один, восстановлений ноль. При повторении численные идентификаторы и порты будут другими.

В дополнительных сценариях выжившие сессии отвечают сериями по 16 сообщений до восстановления, внутри вызова запуска замены и после подтверждения. Проверяются неизменность исходного потока и снимка, завершение процессов, закрытие оставшихся соединений и пустой реестр работников. В случае искусственной ошибки тестовый адаптер завершает уже запущенную замену до передачи координатору.

## Правила и процессы · policy.rs

| Сценарий | Тест | Статус |
|---|---|---|
| Chrome важнее сайта, правило для обычного Git, поддомены, двойники, строгая неопределённость | `tree_precedes_sites_and_domains_match_whole_labels` | проверено |
| Неизвестный владелец, приоритет явного запрета | `unknown_owner_and_explicit_denial_fail_closed` | проверено |
| VS Code, терминал, Git, Python и потомок, обычный Git, завершение родителей и повтор PID | `descendants_keep_their_root_after_exit_and_pid_reuse` | проверено |
| Внешний запуск, повторное использование, несовместимые правила предков и приложения | `bypass_reuse_and_conflicting_launches_are_checked` | проверено |
| IP вместо имени и конфликт двух правил сайтов | `ip_literals_and_conflicting_domains_do_not_prove_a_site` | проверено |
| Пустой путь, отсутствующий сервер, дубли, ошибочное имя | `malformed_and_duplicate_profile_entries_are_rejected` | проверено |

## Координатор и автомат · runtime.rs

| Сценарий | Тест | Статус |
|---|---|---|
| Допуск только с защитой, движком, TUN, DNS и ожидаемым выходом | `every_required_confirmation_gates_admission` | проверено |
| Живой движок и потеря доставки до распознавания, затем блокировка двух групп A, сохранение B и C | `silent_outage_only_loses_delivery_then_blocks_both_groups` | проверено |
| IDE и Docker CLI на A, демон на C, изоляция отказа C | `docker_daemon_is_independent_of_ide_client` | проверено |
| Авария процесса, TUN, DNS, защиты, физической сети или VPS, проверка точных изменений ресурсов | `failures_repair_only_the_lost_resource` | проверено |
| Интервалы 1, 2, 5, 10, 30, 60, предел, сброс и запрет дублей | `backoff_caps_resets_and_coalesces_faults` | проверено |
| Старая проба, повтор результата, неверное поколение, истечение свежести и обратный ход часов | `late_probes_timers_and_instances_cannot_revive_a_route` | проверено |
| Ручная остановка во время повтора, устаревшая версия команды и повторная доставка | `manual_stop_cancels_recovery_and_stale_commands` | проверено |
| Закрытие окна, отмена, тайм-аут, ошибка, область разрешения, запрет, срок и повтор команды | `only_explicit_scoped_consent_expires_and_cannot_be_replayed` | проверено |
| Перезапуск контроллера, отзыв исключений, новая проверка живого работника | `controller_restart_revokes_grants_and_requires_new_evidence` | проверено |
| Последняя исправная политика при ошибке, дубли, отсутствующий маршрут, отклонение каскада, версия замены | `rejected_profiles_preserve_last_good_policy` | проверено |
| Разные ресурсы двух маршрутов к одной записи сервера | `separate_routes_can_share_a_server` | проверено |
| Ошибочная область или срок исключения, досрочное закрытие прямого доступа | `only_an_actual_tree_root_can_receive_a_grant` | проверено |
| Изменение правил отзывает незавершённую проверку затронутого маршрута | `policy_edits_discard_affected_inflight_checks_only` | проверено |
| Перезапуск контроллера заменяет старый таймер без изменения срока | `restart_supersedes_timers_without_losing_the_delay` | проверено |
| Несколько потерь одновременно с неверным выходным адресом | `compound_failure_keeps_all_losses_and_requires_exit_review` | проверено |
| Все 10 000 последовательностей длины 4 из 7 отказов, повтора, проверки и отмены. Блокировка, отсутствие Direct, неизменность B и возврат разрешённого пути | `fault_sequences_never_escape_and_recovery_restores_service` | проверено |

## Адаптеры и CLI · contracts.rs и cli.rs

| Сценарий | Тест | Статус |
|---|---|---|
| Один контракт для исправного и ошибочного адаптера, создание TUN и DNS, запуск, остановка, частичный отказ и сохранение соседа | `adapter_contract_is_route_local_and_errors_are_observable` | проверено |
| Ошибка закрытия прямых соединений и независимое истечение разрешения соседа | `failed_direct_cleanup_cannot_admit_tunnel_traffic` | проверено |
| Ошибка остановки не открывает прямой выход даже при повторе запроса | `a_failed_stop_cannot_grant_direct_access` | проверено |
| Воспроизводимость, границы симуляции, маршруты, запоздалые проверки, число нарушений | `demo_is_repeatable_and_checks_invariants` | проверено |
| Неизвестная команда, отсутствие и избыток аргументов, отсутствие исходных аргументов в ошибке | `malformed_commands_do_not_echo_input` | проверено |

## Добавлено при аудите · проверено

| Файл | Тест | Проверка |
|---|---|---|
| process_isolation | `repeated_a_crashes_preserve_b` | Четыре аварии A, B отвечает 1–193 |
| process_isolation | `repeated_b_crashes_preserve_a` | Четыре аварии B, A отвечает 1–193 |
| process_isolation | `middle_worker_crash_preserves_both_neighbors` | Авария B, A и C отвечают 1–49 |
| process_isolation | `two_workers_down_before_repair_preserve_the_third` | A и B остановлены до начала восстановления, C отвечает 1–65 |
| process_isolation | `failed_replacement_is_reaped_and_neighbors_keep_exchanging` | Ошибка запуска замены A, успешный повтор, B и C отвечают 1–65 |
| policy | `unsupported_name_encodings_cannot_prove_an_unbound_destination` | Неизвестные форматы, Unicode, IDNA, IP и некорректные метки в профиле и запросе |
| policy | `stale_pid_snapshots_cannot_reregister_as_unbound` | Одинаковое или меньшее поколение с другим запуском |
| policy | `invalid_edges_and_cycles_cannot_build_a_tree` | Нулевые поля, самоссылка, цикл, отсутствующий родитель, повторный выход |
| policy | `ten_thousand_descendants_follow_policy_even_after_ancestor_exit` | Цепочка Git, Python, Node.js, выход предков и изменение правил |
| policy | `browser_children_and_same_route_suffixes_keep_their_bindings` | Потомки двух браузеров, вложенные правила одного маршрута, 253 и 254 байта |
| contracts | `restart_retries_unfinished_direct_cleanup` | Повтор закрытия прямых соединений после ошибки |
| contracts | `failed_stop_cannot_be_bypassed_by_removing_the_rule` | Удаление правила до и после завершения очистки |
| contracts | `failed_engine_stop_during_repair_keeps_all_other_losses` | Ошибка при замене движка вместе с потерей TUN и DNS |
| runtime | `previous_coordinator_cannot_confirm_a_new_session` | Чужое подтверждение при одинаковых локальных счётчиках |
| runtime | `timers_and_faults_are_local_to_the_coordinator` | Чужие таймер и снимок |
| runtime | `delayed_consent_from_another_controller_is_rejected` | Чужое разрешение Direct |
| runtime | `lost_probe_dispatch_cannot_stall_startup_or_recovery` | Потеря события запуска пробы |
| runtime | `virtual_clock_exhaustion_cannot_create_an_immediately_due_loop` | Переполнение срока повтора |
| runtime | `fresh_background_probe_survives_expiry_of_previous_evidence` | Между двумя подтверждениями действует блокировка |
| runtime | `surviving_engine_can_report_exit_after_tun_replacement` | Поколения уцелевших движка, TUN и DNS |
| runtime | `retained_resource_loss_while_stopped_is_repaired_only_on_connect` | Утрата TUN и DNS во время остановки и исключения |
| runtime | `grant_scope_survives_parent_exit_but_never_moves_to_a_new_process` | PID, запуск, отзыв, замена группы, закрытие окна и смена политики |
| runtime | `maximum_deadline_and_command_numbers_do_not_wrap` | Docker, крайние сроки и номер команды |
| runtime | `stop_during_checks_and_partial_start_is_repeatable` | Отмена при частичном старте и проверке, повторная остановка |
| runtime | `policy_change_during_recovery_supersedes_only_affected_timer` | Отклонение неверной топологии и адресная замена таймера |
| runtime | `prolonged_outage_and_lost_rechecks_obey_backoff` | 2 000 попыток с потерей результатов и недоступным выходом |
| scale | `one_to_one_hundred_routes_recover_without_touching_neighbors` | Восемь размеров модели, общий VPS, два дерева на маршрут и независимые сроки |
| scale | `seeded_long_sequences_require_both_safety_and_availability` | 64 последовательности по 512 событий с воспроизводимыми начальными значениями |

## Границы исходного результата

В исходной песочнице запуск работника завершился с `Operation not permitted (os error 1)`. После разрешения обычного локального запуска вне неё все тесты и серии повторов выполнены. Подмены обмена и пропуска тестов нет. При запрете loopback полный набор завершится ошибкой.

Реальные Xray, TUN, фильтрация, DNS, внешние IP, UDP/QUIC, браузеры, Docker, systemd и перезагрузка ОС — **не запускалось**. Непрерывность локальной TCP-сессии не подтверждает защиту от сетевых утечек.

## Этап 1.1 · воспроизведение

Все команды выполняются из корня. Требуется возможность запускать дочерние процессы и привязывать порт к loopback. Подмена таких запусков имитацией не предусмотрена.

```bash
bash scripts/prepare-ubuntu.sh --check
cargo metadata --format-version 1 --locked --offline
cargo tree --workspace --all-features --locked --offline
for script in scripts/*.sh; do bash -n "$script" || exit 1; done
cargo fmt --all -- --check
cargo check --workspace --all-targets --all-features --locked --offline
cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings
cargo build --workspace --all-features --locked --offline
cargo build --release --workspace --all-features --locked --offline
cargo test --workspace --all-features --locked --offline -- --list
cargo test --workspace --all-features --locked --offline
cargo test --workspace --all-features --locked --offline -- --test-threads=1
cargo test --release --workspace --all-features --locked --offline
cargo test --locked --offline --test process_isolation -- --nocapture
cargo test --locked --offline --test lifecycle --test independence -- --nocapture --test-threads=2
cargo test --locked --offline --lib two_controller -- --nocapture
cargo run --locked --offline --bin ng-sim -- demo
bash scripts/check.sh
bash scripts/stress.sh
cargo run --release --locked --offline --example model_bench
cargo build --release --locked --offline --example shapes
for shape in same wide unique routes; do
  for n in 100 500 1000 2000 10000; do
    target/release/examples/shapes "$shape" "$n" || exit 1
  done
done
git diff --check
git status --short --branch
```

Чтобы отдельно повторить конкуренцию, выполнить `bash scripts/concurrency.sh 20`. Один раунд включает обе расстановки. Для одного главного теста достаточно `cargo test --locked --offline --test independence three_routes -- --nocapture`. Для проверки каждой строки ниже используется `cargo test --locked --offline --test ИМЯ_ФАЙЛА ИМЯ_ТЕСТА` без расширения rs. Для тестов библиотеки применяется `--lib` вместо `--test ИМЯ_ФАЙЛА`.

## 39 новых тестов · проверено

| Цель | Тесты | Проверка |
|---|---|---|
| lib | `two_controller_processes_reconcile_a_surviving_worker` | Два запуска, старые события, самостоятельное истечение в адаптере, передача ресурсов, исходный поток 1–5 |
| lib | `exhausted_probe_timer_work_and_generation_cannot_wrap`, `identity_source_failure_and_command_exhaustion_preserve_revocation` | Пределы и ошибка получения сеанса |
| cli | `broken_output_is_an_io_failure_without_a_panic`, `closed_pipes_are_reported_by_demo_and_worker` | Ошибки записи, закрытый pipe, код 1 |
| contracts | `new_grant_cannot_implicitly_retry_failed_cleanup` | Повтор разрешения поверх долга |
| policy | `missed_exit_and_reordered_exit_cannot_resurrect_unbound_git`, `exit_before_start_records_the_generation_even_with_a_live_predecessor` | Противоречивые наблюдения, живой предшественник и новый процесс |
| policy | `suffix_index_agrees_with_linear_reference` | 320 сравнений с линейным эталоном |
| policy | `pid_history_has_a_fail_closed_limit_with_reuse_for_known_slots`, `unique_custom_names_fit_a_deep_chain_after_ancestor_exit_and_rule_changes` | 65 536 разных PID, 10 000 разных имён, конфликт и возврат |
| runtime | `independent_stops_accept_the_same_snapshot_in_reverse_order`, `a_refresh_is_invalid_at_its_own_deadline_and_afterwards`, `a_server_outage_affects_all_dependents_but_keeps_local_resources` | Независимые команды, границы пробы, общий VPS |
| lifecycle | `each_effect_requires_evidence_and_lost_replies_are_reconciled`, `unavailable_capabilities_unknown_owners_and_bad_observations_block` | 6 шагов × ошибка до эффекта, после него и потеря ответа. Отдельно неизвестный владелец, отсутствие функций и неверный отчёт |
| lifecycle | `deadlines_dominate_delivery_order_and_duplicate_or_foreign_completion`, `stop_supersedes_start_partial_effects_and_probe_in_either_order` | 4, 5, 6 секунд в двух порядках. Пять фаз отмены и подтверждения |
| lifecycle | `late_stop_and_release_are_fenced_at_effect_time`, `policy_edit_cancels_only_affected_repair_and_preserves_neighbor_probe` | Отложенное удаление трёх видов ресурсов, смена профиля |
| lifecycle | `seeded_start_cancel_expiry_and_late_effect_traces` | 32 семени от 1 до 32, по 128 опытов с выбором шага и исхода. При ошибке видны seed, шаг и до 6 последних пар событий |
| lifecycle | `early_revocation_survives_a_failed_close_and_recovery_after_takeover`, `missing_direct_capability_and_response_loss_never_publish_a_permit`, `known_guard_failure_revokes_a_temporary_permit` | Досрочный отзыв, исчезновение защиты и отсутствие подтверждения |
| lifecycle | `pre_fault_command_cannot_convert_a_later_outage_into_direct`, `command_prepared_before_a_failed_effect_cannot_reopen_after_repair`, `recovery_supersedes_a_command_prepared_before_handover` | Три способа устаревания согласия |
| lifecycle | `a_storm_of_revocations_cannot_postpone_the_same_cleanup`, `exhausted_deferred_clock_does_not_leave_unreachable_work` | 2 000 повторов Stop и последняя отметка времени |
| independence | `three_routes_stay_responsive_under_a_real_stall`, `real_time_revocation_runs_without_commands_or_decisions` | Роли A и B меняются, C сохраняет TCP. Отдельный стенд с Instant без обслуживания извне |
| independence | `held_repair_keeps_tunnel_tcp_then_stop_cancels_a_probe`, `two_stalls_and_negative_control_distinguish_revocation_from_cleanup` | TCP при ремонте и ручной Stop. Наблюдатель различает Block и незакрытый поток |
| independence | `independent_progress_for_each_held_operation_and_overload`, `a_live_profile_swap_does_not_stall_expiration_or_consume_neighbor_evidence` | 9 точек удержания × 256 конкурирующих запросов, Busy, приоритет отзыва, сверка после смены правил |
| independence | `panic_and_disconnected_adapter_are_observable_and_recoverable`, `stopped_service_never_serves_an_old_snapshot` | Контролируемая паника и разрыв канала, успешный повтор и остановка |
| independence | `cooperative_cancel_reaps_noncooperative_child_by_handle`, `early_worker_exit_and_missing_executable_fail_readiness` | Дочерний процесс в ожидании accept, отмена, kill по Child, сбор статуса, две ошибки запуска |

Неизменённые выборки включают 10 000 последовательностей длины 4, 64 серии по 512 событий с семенами 1–64, 1, 2, 3, 5, 10, 25, 50 и 100 маршрутов, 10 000 потомков и 2 000 повторов восстановления с 200 потерянными результатами. Новые 4 096 опытов подсчитаны отдельно. Ошибок с воспроизводимыми семенами в итоговом наборе нет. Состояние тестового адаптера, счётчик потоков и TCP наблюдаются отдельно от решения в памяти. Реальную защиту пакетов эти испытания не измеряют.

## Регрессии после переноса · 21 декабря · проверено

| ID | Цель и тест | Проверка |
|---|---|---|
| R1 | policy · `conflicting_identity_quarantines_only_the_disputed_generation` | Конфликт запуска, выхода, типа или родителя. Новое поколение, точный повтор, запоздалый выход. |
| R2 | lifecycle · `grant_requires_cleanup_capabilities_at_execution_and_confirmation` | Потеря Revoke или CloseDirect перед эффектом или при подтверждении Grant. |
| R3 | lifecycle · `revoked_flows_keep_their_deadline_even_after_takeover` | Ошибка CloseDirect, самостоятельное истечение старого потока в t=20, включая смену владельца. |
| R4 | lifecycle · `independent_expiry_during_revoke_does_not_abort_cleanup` | Истечение между Inspect и Revoke с завершением очистки. |
| R5 | lifecycle · `expired_first_inspection_cannot_claim_the_adapter` | Просроченный первый вызов и успешный запуск другого координатора. |
| R6 | lifecycle · `takeover_rejects_ambiguous_survivors_before_rebinding_any_resource` | Пересечение с чужим ресурсом до и после переназначения, атомарный отказ. |
| R7 | lifecycle · `lost_takeover_inspection_preserves_verified_survivors_on_retry` | Потеря первого ответа, поздняя доставка, повтор Inspect и Verify без Stop, свежая проба. |
| R8 | lifecycle · `interrupted_stop_cannot_reuse_a_failed_engine_on_reconnect` | Авария движка, неудачный Stop, повторный Connect, замена и отказ от старого события. |
| R9 | independence · `service_cannot_reuse_evidence_from_detached_adapters` | Замена адаптеров, отзыв Direct B, требование новой пробы A и обслуживание созревшего таймера C. |

Итог по целям — 3 lib, 4 cli, 7 contracts, 11 independence, 22 lifecycle, 17 policy, 7 process_isolation, 32 runtime, 2 scale. Внутренние роли двух контроллеров и работника не прибавляют имён. Проверки в одном потоке относятся к запуску тестов через libtest. Внутри конкурентных сценариев по-прежнему работают отдельные потоки и процессы.

<a id="tests-21b"></a>
## 2.1B · проверка при запуске ELF

После загрузки [проверенного окружения](LAB.md#local-env) из корня клона выполнены следующие команды. Нужны системный cc, qemu-img и возможность открыть loopback-сокет.

```bash
bash scripts/prepare-ubuntu.sh --check
python3 -B -m unittest discover -s scripts/lab -p test_enforcement.py -v
python3 -B -m unittest discover -s scripts/lab -v
bash scripts/check.sh
cargo test --workspace --all-features --locked --offline --release
for script in scripts/*.sh scripts/lab/lab; do bash -n "$script" || exit 1; done
shellcheck scripts/*.sh scripts/lab/lab
git diff --check
git diff --cached --check
```

Пройдены 105 Rust-тестов в каждом профиле, 70 дополнительных TCP-испытаний, demo с нулём нарушений, все проверки check.sh и shell. В Python прошли 96 тестов без пропусков. Сохранены 68 прежних. [28 новых](../scripts/lab/test_enforcement.py) проверяют компиляцию гостевой команды, независимую полноту плана, порты, контрольные данные, SYN, исход и идентичность запуска, профиль, аудит, подмену и потерю доказательств. Пример регрессии — test_foreign_payload_on_allowed_tuple отличает чужой маркер от утечки, test_denied_marker_on_different_port обнаруживает перенесённый запрещённый маркер.

Отдельно выполнены [обе команды KVM и оба режима повторного анализа](LAB.md#enforcement). В 2.1B обычный отчёт должен подтверждать минимальный UDP до расширения, 110 отказов и 150 штатных доставок на каждое из шести сочетаний. Отрицательный контроль не входит в эти числа. [Итог, искажения копий и измерения CPU/RAM](AUDIT-STAGE-2.1B.md).

<a id="review-21b"></a>
## Независимая приёмка 2.1B

На коде c94937b с тестами 7cbb3a7 повторены [команды 2.1B](#tests-21b). Все 105 имён Rust совпадают с исходными в debug и release, 70 дополнительных TCP и demo прошли. В Python сохранены все 96 имён. Добавлен 31 тест, всего 127. В [test_enforcement.py](../scripts/lab/test_enforcement.py) теперь 59 проверок. Фикстура старой серии дополнена настоящей структурой профиля, аргументами, отдельными идентичностями трассировщиков, временем и полями решения ядра.

- PlanTest независимо сверяет закрытый диапазон 660 портов и эталон AAAA.
- EvidenceTest охватывает подмены аудита, разрешений, идентичности, порядка, типа чисел, версий, окна, лишние и потерянные вызовы, неоднозначные метки, повреждение хвоста PCAP и квитанции версии 3.
- TcpTest, TraceTest и CorrelationTest проверяют контрольный handshake, повтор SYN, RST, ранний ACK, ошибку connect, порядок exec и retry, нумерацию аудита и отказов, часы и границы фаз.

[Итоги](AUDIT-STAGE-2.1B-REVIEW.md) включают исходные серии, 51 искажение копии полного архива, отрицательный эксперимент с разными шкалами часов, повторные загрузки и два режима разбора. Для повтора без VM используйте [команды и переменные LAB](LAB.md#enforcement) с obs=2bf10ed44dcb4b5384219667a76a8c54 и app=7aefa0c13ab4433da0733af700f0648d, затем с app=4298182128a749f6a0b7498a88ee1a7c. Обычный код 0, строгий 2 только по предусмотренному UDP-контролю.

<a id="revocation"></a>
## 2.1C · 23 декабря 2026

На базе dc05325 и после изменений проверены metadata, tree, fmt, check, Clippy с -D warnings, сборка, 105 Rust debug и 105 release, 10 × 7 дополнительных TCP, demo без нарушений, Bash, ShellCheck и diff --check. Списки имён сравнены. Из 127 прежних Python сохранены все. Всего прошли 147. В test_revocation.py 20 новых тестов. PlanTest проверяет формулу, пропуск сценария, компиляцию и раздельные выводы. IdentityTest проверяет cookie, inode, поколение PID и квитанции write. StreamTest проверяет сегментацию, объединение, повторы, конфликт, reconnect, ACK, RST и один запрещённый сегмент.

[Повтор](LAB.md#revocation) rev_mutations.py на копиях минимальной серии в памяти дал 17 INCONCLUSIVE при подмене cookie, FD, PID, поколения, PRE, POST, порядка, роли, трассы, контроля, аудита, сеанса, метки, готовности, уборки, повреждении и усечении PCAP. Вставка сегмента с запрещённым маркером дала VIOLATION. Исходники доказательств не переписывались. [Три системных серии](AUDIT-STAGE-2.1C.md) проверены отдельно.
