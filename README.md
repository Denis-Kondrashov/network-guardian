# Network Guardian · модель, реестр Linux и лаборатория

**Сетевая защита ОС не активирована**

[ng-linux](docs/LINUX-RESOURCE-OBSERVER.md) запускает собственные дочерние процессы без сети, показывает PID и группы трёх маршрутов, проверяет перезапуск A и собирает статусы. [Supervisor](docs/LINUX-ENGINE-SUPERVISOR.md) автоматически восстанавливает завершившийся процесс. Для машинного вывода используйте `demo --json` или поток событий `supervise --json`. Нужен доступ к собственным процессам в procfs.

Локальная модель правил и восстановления маршрутов на Rust для Ubuntu. Демо `ng-sim` работает с синтетическими данными. Процессные тесты запускают собственные экземпляры `ng-sim` и передают данные только по TCP на `127.0.0.1` со случайными портами. Работающий VPN и настройки ОС остаются без изменений.

Проверенная база — `main`. Начните с [передачи проекта](HANDOVER.md#agent) и [статуса](docs/STATUS.md). В локальной ветке `feature/linux-app-enforcement` проверен [запрет новых IP-сокетов при запуске двух лабораторных ELF](docs/AUDIT-STAGE-2.1B.md). [Запуск](docs/LAB.md#enforcement). [Независимая приёмка](docs/AUDIT-STAGE-2.1B-REVIEW.md) выполнена в локальной ветке `review/linux-app-enforcement`. [2.1C](docs/AUDIT-STAGE-2.1C.md) показал сохранение доступа у другого держателя сокета. [Failover](docs/FAILOVER-DESIGN.md) остаётся проектом.

- [Контракты Guard](docs/GUARD-CONTRACTS.md) и [реестр guardian-linux](docs/LINUX-RESOURCE-INVENTORY.md) проверяют переданные наблюдения. Системный исполнитель сетевой политики пока не подключён.
- [Воспроизведение на втором компьютере](docs/AUDIT-PORTABILITY-2.1A.1.md) и [поиск локального окружения](docs/LAB.md#local-env)

- [Аудит лаборатории](docs/AUDIT-LAB-ACCEPTANCE.md) и [решения](docs/decisions-0.2.ru.md)
- [Отложенные задачи](docs/BACKLOG.md) и [следующие проверки](docs/NEXT-STEPS.md)

Для проверки доставки и наблюдения за пакетами доступна отдельная [лаборатория Ubuntu на KVM](docs/LAB.md). Команды модели ниже работают без VM и скачивания образа.

## Запуск из корня проекта

Нужны стабильный Rust с Cargo, rustfmt, Clippy, системный компоновщик, Bash и timeout. Проверка окружения доступна через `bash scripts/prepare-ubuntu.sh --check`. Установка пакетов и права администратора при обычном запуске не нужны.

```bash
cargo build --workspace --all-features --locked --offline
cargo run --locked --offline --bin ng-linux -- demo
cargo run --locked --offline --bin ng-linux -- supervise
cargo run --locked --offline --bin ng-sim -- demo
cargo test --workspace --all-features --locked --offline
```

Полный цикл одной командой включает проверку графа зависимостей, форматирования, сборку, Clippy с запретом предупреждений, тесты, ещё 10 повторов семи TCP-сценариев и три демонстрации.

```bash
bash scripts/check.sh
```

Для проверки автоматизации без запуска VM нужны Python 3.11+, qemu-img, Bash, временный каталог и доступ к loopback.

```bash
python3 -B -m unittest discover -s scripts/lab -v
git diff --check
```

Расширенная проверка в release повторяет семь прежних испытаний 100 раз и сценарий удержания адаптера в двух направлениях 20 раз. Количество раундов отдельного прогона задаётся аргументом `bash scripts/concurrency.sh 20`.

```bash
bash scripts/stress.sh
cargo run --release --locked --offline --example model_bench
```

Главные испытания можно воспроизвести отдельно. Первое удерживает работающий адаптер до явного сигнала. Второе сменяет процесс управления при живом TCP-соединении.

```bash
cargo test --locked --offline --test independence three_routes -- --nocapture
cargo test --locked --offline --lib two_controller -- --nocapture
```

В демо Chrome и дерево VS Code используют A, Firefox использует B, Docker использует C. При потере пути A обе группы на A остаются без связи. Ненулевой код завершения указывает на ошибку или нарушение ожидаемого поведения.

- [Итог переноса, 20 прежних замечаний и 9 новых регрессий](docs/AUDIT-TRANSFER.md)
- [Контекст проекта и план следующего эксперимента](HANDOVER.md)
- [Как устроены операции, сроки и сверка ресурсов](docs/STAGE-1.1.md)
- [Аудит этапа 1.1 и результаты испытаний](docs/AUDIT-STAGE-1.1.md)
- [Аудит этапа 1, исправления и измерения](docs/AUDIT-STAGE-1.md)
- [Устройство модели и следующие этапы](docs/STAGE1.md)
- [Статус и ограничения](docs/STATUS.md)
- [Матрица тестов и доказательство сохранения TCP](docs/TESTS.md)
- [Происхождение и лицензии компонентов](docs/THIRD_PARTY.md)
- [Уточнения 0.2](docs/decisions-0.2.ru.md) и [архитектура 0.1](docs/Network-Guardian-Architecture-Ubuntu-v0.1.ru.md)
