# Проверенная совместимость

Дата проверки: **2026-11-01**. Машиночитаемые версии, URL, размеры и хэши находятся в [fixtures.json](fixtures.json).

Это **статическая проверка официальных Windows x64 файлов**. Установщики, клиент, backend и клиентский JavaScript не запускались. Проверка структуры, сигнатур и синтаксиса не подтверждает вход в аккаунт, доступность модели или работу изменённого клиента на Windows. ARM64 представлен в CI, но официальные ARM64 клиентские файлы в этой проверке не исследовались.

## Официальные источники

Исходная страница загрузки: <https://antigravity.google/download>.

| Файл | Версия | Точный URL |
| --- | --- | --- |
| Desktop installer, Windows x64 | 2.28.2 | [Antigravity-x64.exe](https://storage.googleapis.com/antigravity-public/antigravity-hub/2.28.2-5937220255875072/windows-x64/Antigravity-x64.exe) |
| IDE installer, Windows x64 | 2.6.0 | [Antigravity IDE.exe](https://edgedl.me.gvt1.com/edgedl/release2/j0qc3/antigravity/stable/2.6.0-5526304964083712/windows-x64/Antigravity%20IDE.exe) |
| Shared IDE backend, Windows x64 | 1.4.12 | [cli_windows_x64.exe](https://storage.googleapis.com/antigravity-public/antigravity-cli/1.4.12-4768735748292608/windows-x64/cli_windows_x64.exe) |

SHA-256 установщиков вычислены локально для идентификации проверенных файлов; это не отдельная проверка подписи издателя. Для shared backend дополнительно проверено точное совпадение SHA-512 с [официальным manifest](https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/windows_amd64.json). Этот endpoint изменяется при выпуске новых версий; его ответ на дату проверки сохранён в `fixtures.json`.

## Что обнаружено в реальных файлах

| Компонент | Подтверждённая структура и сигнатуры |
| --- | --- |
| Desktop 2.28.2 | `resources/app.asar` и `resources/bin/language_server.exe`. В `dist/main.js` по одному `./languageServer` и `./ipcHandlers`; все четыре запрещающих auth-gate строки и старые hook-маркеры отсутствуют. Текущий предикат `modern_desktop` выполняется. |
| Desktop native | PE x64; 8 вхождений `ineligible`, 0 `inexigible`, 2 `https_proxy`, 0 `AG_LS_PROXY`. Certificate table отсутствует. |
| IDE 2.6.0 | `resources/app/out/main.js`; точный `IDE_PATTERN` совпадает один раз, все 12 групп присутствуют. Исходный файл прошёл `node --check`. |
| Shared agy 1.4.12 | PE x64; 9 вхождений `ineligible`, 0 `inexigible`, 2 `https_proxy`, 0 `AG_LS_PROXY`. Certificate table присутствует. |

Весь IDE installer проверен по списку файлов: он не содержит `agy.exe` или `language_server.exe`. Код `resources/app/extensions/agy/vscode/extension.js` устанавливает backend в `%USERPROFILE%\.gemini\bin\agy.exe` и получает Windows x64 manifest по `/manifests/windows_amd64.json`. Для проверки был отдельно загружен именно указанный manifest файл 1.4.12. Значение `1.107.0` в IDE `package.json`/`product.json` — версия базы VS Code, а не версия продукта IDE.

У Desktop проверен **реальный `dist/main.js` из ASAR**, а не только номер версии: 21588 байт, SHA-256 `66fa884c96dee5dd6a536711d35fc90fee853e9a2eede40fb4d1ab576e4ea50f`. Он также совпадает с integrity hash записи ASAR. Проверенные отсутствующие строки: `_handleAuthErrorResponse`, `getUserStatus`, `"AUTH_SUCCESS"`, `"SET_INELIGIBLE"`, `AG_PROXY_HOOK`, `/*[AG_PATCHED]*/`, `/*[AG_EXT_PATCHED]*/`, `// UNLOCKED`, `AG_LS_PROXY`.

## Воспроизведение статических тестов

Vendor-файлы не включены в репозиторий. Загрузите зафиксированные URL, проверьте хэши из `fixtures.json`, извлеките файлы и укажите свои локальные пути. Команды ниже рассчитаны на shell с синтаксисом Bash и собранный Rust test target; они не запускают клиент. JS тест требует `node` в `PATH` и использует только `node --check`.

```bash
AG_LOCAL_NATIVE_FIXTURE=/path/to/desktop/resources/bin/language_server.exe \
  cargo test --locked --offline official_native_fixture_has_only_the_expected_byte_deltas -- --ignored --nocapture

AG_LOCAL_NATIVE_FIXTURE=/path/to/cli_windows_x64.exe \
  cargo test --locked --offline official_native_fixture_has_only_the_expected_byte_deltas -- --ignored --nocapture

AG_LOCAL_IDE_FIXTURE=/path/to/ide/resources/app/out/main.js \
  cargo test --locked --offline official_ide_fixture_and_transformed_js_both_parse -- --ignored --nocapture
```

Все три production transform проверки **успешно выполнены 2026-11-01** на извлечённых официальных x64 файлах. Desktop: ровно 8 изменённых байтов; shared agy: ровно 9; размер каждого файла, PE headers и обе формы `https_proxy`/`HTTPS_PROXY` сохранены. Для IDE исходный и преобразованный JS успешно прошли `node --check`.

| Результат production transform | SHA-256 |
| --- | --- |
| Desktop native после патча | `4e6d4adcdf56872201e37c011cabf790186c253c6492502500bb758da189d819` |
| Shared agy после патча | `08e003dee15c865c1da101fb811f4443cd7a86ddc88b423a6a6690435d7aa57c` |
| IDE main.js после патча | `ba3ca0f7c2a2f3392643ad25a214d70eab635d668bb15c56878f3b40fc30e086` |

Обычный `cargo test` пропускает эти внешние fixtures. Описанная проверка использовала production функции `inspect`/`transform`; это всё ещё проверка файлов, а не запуск приложения, вход или запрос к модели.

## Как извлекались файлы

Desktop installer — NSIS. Официальным [7-Zip 26.05](https://github.com/ip7z/7zip/releases/tag/26.05) извлечён `$PLUGINSDIR/app-64.7z`, затем нужные файлы приложения. SHA-256 Linux x64 архива 7-Zip сверён с release asset digest API до запуска архиватора.

IDE installer содержит Inno Setup 6.4.0.1. Использован [официальный innoextract, commit 6e9e34ed0876014fdb46e684103ef8c3605e382e](https://github.com/dscharrer/innoextract/tree/6e9e34ed0876014fdb46e684103ef8c3605e382e): release 1.9 не поддерживает этот формат. Для сборки использованы GCC 13.3 и зависимости из подписанного Ubuntu noble snapshot `20260828T000000Z`; пакеты скачаны и распакованы во временный sysroot без системной установки. Внутри Inno нужные пути начинаются с `code$GetDestDir/resources/app/`. Команда `innoextract --extract --output-dir ... --include 'code$GetDestDir/resources/app/out/main.js' ...` не запускает installer.

ASAR прочитан как контейнер данных: проверены длины header, смещения и размер записи `dist/main.js`; содержимое JS не выполнялось. Все vendor-файлы и extraction tools хранились вне репозитория.

## Ограничения

Изменение байтов подписанного `agy.exe` нарушает соответствие исходной Authenticode подписи. У проверенного agy certificate table начинается по offset `212931072`, размер `10392`; цепочка доверия сертификата отдельно не проверялась. Восстановление побайтно проверенного оригинала возвращает исходный файл.

Штатное обновление клиента или backend может заменить изменённые файлы. Sidecar официального загрузчика хранит version metadata с размером, временем изменения и inode; patcher его не изменяет. После замены файла официальный клиент может повторно проверить версию. Не следует считать старый backup подходящим для новой версии.

Windows CI запускается по `push`, `pull_request` и `workflow_dispatch`, без фильтра веток и без пользовательских secrets. Он проверяет форматирование, Clippy, unit tests, сборку и `--help`/`--version` на x64 и ARM64, затем загружает EXE с `BUILDINFO.json` и `SHA256SUMS`. GitHub может потребовать включения Actions для нового fork. До успешного конкретного run наличие workflow не является результатом Windows тестирования. Зафиксированные Rust/dependencies и `/Brepro` помогают повторить сборку, но побайтовая воспроизводимость двух независимых сборок ещё не доказана.
