# Сборка и проверки SSH Hub

Все команды выполняются из корня репозитория на macOS. Готовые приложения доступны в [GitHub Releases](https://github.com/akinin/ssh-hub/releases/latest).

## Зависимости

- Xcode Command Line Tools: Swift, Clang, macOS SDK и системные инструменты упаковки.
- CMake, make, Perl и curl для FreeRDP/OpenSSL.
- Rust и Cargo через rustup; обе целевые платформы для универсальной сборки.
- Go 1.24 или новее; проверенная версия CI — 1.27.3. Свой путь к Go можно передать через `SSH_HUB_GO`.
- Python 3, пакет `cryptography` и `keepassxc-cli` для соответствующих интеграционных проверок KeePass.

```sh
rustup target add aarch64-apple-darwin x86_64-apple-darwin
```

SwiftTerm и изменённая keepass-rs включены в `Vendor/`, Go-зависимости — в `WireGuardHelper/vendor/`. Сохраняй версии, контрольные суммы и лицензии этих зависимостей. Набор vendored-исходников включает платформы, отличные от macOS: это содержимое закреплённых зависимостей, а не мусор сборки.

Первая сборка скачивает закреплённые исходные архивы FreeRDP/OpenSSL с проверкой SHA-256 и зависимости Cargo по `KDBXHelper/Cargo.lock`. Кэши RDP и Swift для разных архитектур разделены.

## Подпись

Для релизной сборки нужен сертификат с приватным ключом, чей публичный отпечаток закреплён в `Signing/signing-identity.sha1`. Приватный ключ в репозиторий не входит. Отсутствие сертификата останавливает сборку; автоматического перехода на ad-hoc нет.

Для собственной локальной разработки можно явно выбрать ad-hoc:

```sh
SSH_HUB_SIGN_IDENTITY=- zsh Scripts/build.sh /private/tmp/ssh-hub-dev
```

Такую сборку не следует публиковать как официальный подписанный релиз. Подпись и нотарификация описаны в [Signing/README.md](../Signing/README.md).

## Универсальная сборка

```sh
zsh Scripts/build.sh /private/tmp/ssh-hub-build
zsh Scripts/package-dmg.sh /private/tmp/ssh-hub-build /private/tmp/ssh-hub-dist --skip-build
```

`Scripts/build.sh` запускает проверки, собирает приложение и помощники для обеих архитектур, объединяет `arm64` и `x86_64`, затем подписывает комплект. Результат: `/private/tmp/ssh-hub-build/SSH Hub.app`. `Scripts/package-dmg.sh` проверяет подпись и архитектуры перед упаковкой DMG.

Для SwiftPM используется `--build-system native`; этот флаг нужен и при ручном повторении команд из скрипта. Минимальная целевая версия — macOS 14. Если установлен SDK macOS 26.5, скрипт предпочитает его SDK из `xcrun`.

## Проверки

Файлы самостоятельных проверок и стендов лежат в `Tests/`. Тесты Go и Rust остаются в своих проектах, консольная проверка SwiftPM — в `RuntimeTests/`.

Пример короткой проверки без доступа к пользовательским данным:

```sh
swiftc -parse-as-library -swift-version 5 Sources/SSHHub/ApplicationDefaults.swift Tests/ApplicationDefaultsTests.swift -o /private/tmp/ssh-hub-defaults-tests
/private/tmp/ssh-hub-defaults-tests
```

Для проверки декодера VNC и сохранения снимков запусти `swift test --disable-sandbox --filter VNC`. Для проверки самого соединения нужны Python 3 с пакетом `cryptography` и исполняемый файл `remote-protocol-tests`, который создаёт `Scripts/build.sh`. Укажи каталог своей сборки вместо `build`, если он отличается.

```sh
python3 Tests/RemoteIntegrationTests.py --vnc-only build/remote-protocol-tests
```

Тесты VNC используют временные серверы на `127.0.0.1`. Проверяются соединение только с Raw, непрерывный ZRLE, перекрывающиеся области CopyRect, изменение разрешения, статистика, передача текста в обе стороны, отказ от слишком большого сообщения и режим просмотра. Сервер ждёт запрос следующего кадра до отправки данных последнего прямоугольника. При смене разрешения он ожидает один полный запрос нового размера. Клиент сверяет каждый кадр с ожидаемыми пикселями. Swift-тест переподключения принудительно обрывает связь и проверяет восстановление сеанса и отмену при ручной остановке.

Для сравнения производительности запусти `python3 Tests/RemoteIntegrationTests.py --vnc-benchmark build/remote-protocol-tests`. Тест передаёт 25 заранее сжатых кадров ZRLE размером 1920 × 480 с раздельными задержками ответа (40 мс) и передачи (45 мс). Для замера скорости релизного кода добавь `-O` в команду сборки `remote-protocol-tests` из `Scripts/build.sh`. Сравнивай запуски с одинаковыми параметрами компиляции. Стенд измеряет получение и декодирование кадров без графического интерфейса.

Проверка локального MCP на временной базе и собственном loopback-сервере:

```sh
swift test --disable-sandbox --filter MCPTests
```

Для отрисовки его настроек и окна подтверждения добавь `SSH_HUB_RENDER_VAULT_QA=1`. В тестах используются синтетические секреты и внедрённый исполнитель SSH; пользовательские базы и серверы не затрагиваются. [Подключение агента и инструменты MCP](MCP.md).

Проверка подписанной универсальной сборки:

```sh
python3 Tests/UniversalBuildTests.py '/private/tmp/ssh-hub-build/SSH Hub.app'
```

Ручной workflow **Universal macOS smoke** запускает опубликованный предварительный релиз на стандартных GitHub runners Intel и Apple Silicon, проверяет помощники, обновление, настройки и WireGuard loopback. Вход `source_ref` должен совпадать с коммитом, из которого запущен workflow. Права репозитория в CI — только на чтение. CI использует штатное доверие Apple; импорт сертификатов и изменение trust settings не выполняются.

Интеграционные проверки используют временные конфиги и локальные стенды. Не запускай их против пользовательских серверов, подсетей, SSH-конфигов или паролей. Ручные UI-стенды также используют отдельные тестовые данные.

## Локальная база и облако

`Tests/Vault` — SwiftPM-тесты шифрования SQLite, обязательного открытия базы, блокировки и очистки рабочего пространства, Touch ID с тестовым адаптером, переноса SSH-ключей, AppStorage, восстановления архивов, двух устройств, конфликтов и offline-повторов. Для проверки без пользовательского Keychain:

```sh
swift test --filter 'PortableVaultTests|MandatoryVaultTests'
```

Все тестовые профили используют собственный временный Application Support и fake AppAccess storage. `CloudIntegrationTests` требует явно переданного файла собственной временной qa-учётной записи, иначе пропускается. `VaultRenderingTests` включается через `SSH_HUB_RENDER_VAULT_QA=1` и рисует только собственные временные формы без показа пользовательских окон. Развёртывание и Python-тесты сервера описаны в [SyncServer/README.md](../SyncServer/README.md).

## Файлы релиза

Публикуемый комплект содержит универсальные ZIP и DMG, `SHA256SUMS` и архив исходников точного тега. Встроенное обновление ожидает стабильный Latest с тегом `vX.Y.Z` и файлом `SSH-Hub-macOS.zip`, содержащим `SSH Hub.app`.

Сборки, кэши, тестовые результаты и пользовательские данные не добавляются в Git. Готовые приложения размещаются в Releases. При подготовке новой версии обновляются версия и номер сборки в `Resources/Info.plist`, а описание изменений помещается в релиз. README остаётся описанием приложения.

## Нотарификация

После подписания выполни `zsh Scripts/notarize.sh /private/tmp/ssh-hub-build /private/tmp/ssh-hub-dist`. Нужен профиль `SSHHub-DeveloperID-Notary` в Связке ключей; секрет вводится владельцем в скрытом запросе `notarytool store-credentials`. Подробности — в [Signing/README.md](../Signing/README.md). Успех подтверждается статусом `Accepted`, `stapler validate` и Gatekeeper для приложения и DMG.
