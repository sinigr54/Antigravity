import Foundation

let version = "0.2.0"
let help = """
ag-local-patch \(version) · macOS · автономный режим
  ag-local-patch [status|plan|apply|restore] [--path ПУТЬ] [--yes]
  ag-local-patch --help | --version

Без параметров в Терминале — меню. Путь — пакет Antigravity.app или файл agy.
status и plan только читают файлы. Перед записью закройте Desktop и CLI.
Desktop по умолчанию меняет только language_server. Сертификат не нужен.
Для полной переподписи пакета предусмотрен отдельный режим --identity и --path.
После замены backend подпись ресурсов .app не совпадёт с изменённым файлом.
restore возвращает соответствующую проверенную копию. --yes пропускает вопрос.
Настройки сети и VPN не меняются. Доступ к аккаунту и моделям не проверяется.
"""

struct Options {
    var command = ""
    var path: Path?
    var yes = false
    var signer: DesktopSigner?

    init(_ args: [String]) throws {
        var it = args.makeIterator()
        while let arg = it.next() {
            switch arg {
            case "--path":
                guard path == nil, let raw = it.next(), !raw.isEmpty, !raw.hasPrefix("-"),
                      !raw.split(separator: "/").contains("..") else { throw Failure("Неверный --path") }
                path = URL(fileURLWithPath: raw, isDirectory: false)
            case "--identity":
                guard signer == nil, let value = it.next() else { throw Failure("Неверный --identity") }
                signer = try DesktopSigner(value)
            case "--yes" where !yes: yes = true
            case "status", "plan", "apply", "restore", "--help", "-h", "--version", "-V":
                try check(command.isEmpty, "Укажите одну команду")
                command = arg
            default: throw Failure("Неизвестный или повторный параметр: \(arg)")
            }
        }
        if signer != nil {
            try check(["plan","apply"].contains(command) && path?.pathExtension == "app",
                      "--identity только для plan/apply с явным --path к Desktop")
        }
        try check(!yes || ["apply", "restore"].contains(command), "--yes только для apply/restore")
    }
}

func candidates(_ explicit: Path?) throws -> [Path] {
    if let explicit { return [explicit] }
    let home = fm.homeDirectoryForCurrentUser
    let apps = [Path(fileURLWithPath: "/Applications/Antigravity.app"), home.child("Applications/Antigravity.app")]
    let commands = [home.child(".gemini/bin/agy"), home.child(".local/bin/agy"),
                    Path(fileURLWithPath: "/opt/homebrew/bin/agy"), Path(fileURLWithPath: "/usr/local/bin/agy")]
    let desktop = try apps.filter(exists), cli = try commands.filter(exists)
    if desktop.isEmpty { print("Desktop не найден") }
    if cli.isEmpty { print("CLI agy не найден в стандартных каталогах") }
    try check(!desktop.isEmpty || !cli.isEmpty, "Укажите --path")
    return desktop + cli
}

func run(_ options: Options) throws {
    var command = options.command
    switch command {
    case "--help", "-h": print(help); return
    case "--version", "-V": print("ag-local-patch \(version) (offline, macOS)"); return
    case "":
        if isatty(STDIN_FILENO) != 0 {
            print(help)
            print("1 — проверить, 2 — план, 3 — применить, 4 — восстановить, Enter — выход")
            guard let answer = readLine(), !answer.isEmpty else { return }
            guard let choice = ["1":"status","2":"plan","3":"apply","4":"restore"][answer] else {
                throw Failure("Неверный выбор")
            }
            command = choice
        } else { command = "status" }
    default: break
    }
    var failed = false, plans = [Plan]()
    for path in try candidates(options.path) {
        print("\n\(path.path)")
        do {
            try check(!path.pathComponents.contains(where: { $0.hasSuffix(".ag-local-backups") }),
                      "Резервная копия не может быть целью")
            if let plan = try Plan.inspect(Target(path), command, signer: options.signer) { plans.append(plan) }
        } catch {
            failed = true
            print("БЛОКИРОВКА: \(error)")
        }
    }
    try check(!failed, "Проверка не пройдена. Установки не изменены.")
    guard command == "apply" || command == "restore", !plans.isEmpty else { return }
    if command == "apply" {
        if let signer = options.signer {
            print("Экспериментально. Desktop, Electron, библиотеки и помощники будут подписаны вашим сертификатом \(signer.fingerprint). Запуск и обновления не гарантированы.")
        }
        if plans.contains(where: { !$0.target.desktop }) {
            print("Подпись CLI будет заменена локальной ad hoc. Возможны проблемы с запуском и обновлениями.")
        }
    }
    if !options.yes {
        try check(isatty(STDIN_FILENO) != 0, "Требуется Терминал или явный --yes")
        print("Подтвердить \(command)? [y/N] ", terminator: "")
        fflush(stdout)
        guard let answer = readLine(), ["y", "yes", "д", "да"].contains(answer.lowercased()) else { return }
    }
    try execute(plans)
}

do {
    try run(Options(Array(CommandLine.arguments.dropFirst())))
} catch {
    fflush(stdout)
    fputs("Ошибка: \(error)\n", stderr)
    exit(1)
}
