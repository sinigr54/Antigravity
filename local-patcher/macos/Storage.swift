import Foundation
import CryptoKit

// Hash the complete tree including paths, types, modes and link destinations.
// Electron framework links are hashed as links and must resolve inside this tree.
func fingerprint(_ root: Path, originalServerHash: String? = nil) throws -> String {
    var digest = SHA256()
    func field(_ value: String) {
        digest.update(data: Data(value.utf8))
        digest.update(data: Data([0]))
    }
    func visit(_ item: Path, _ relative: String, _ depth: Int) throws {
        try check(depth <= 64, "Слишком глубокое дерево")
        let a = try attributes(item)
        field(relative)
        field(String(a[.posixPermissions] as? Int ?? -1))
        switch a[.type] as? FileAttributeType {
        case .typeDirectory:
            field("directory")
            for name in try fm.contentsOfDirectory(atPath: item.path).sorted() {
                try visit(item.child(name), relative + "/" + name, depth+1)
            }
        case .typeSymbolicLink:
            let link = try fm.destinationOfSymbolicLink(atPath: item.path)
            try check(!link.hasPrefix("/") && item.resolvingSymlinksInPath().path.hasPrefix(root.path + "/"),
                      "Внешняя ссылка: \(relative)")
            field("link")
            field(link)
        case .typeRegular:
            try check(a[.referenceCount] as? Int == 1, "Hard link: \(relative)")
            field("file")
            // Reconstruct the original tree hash while still checking the server's
            // path, type and mode. Its actual bytes are checked independently.
            if let originalServerHash, relative == "/" + Target.serverPath {
                field(originalServerHash)
                return
            }
            let file = try FileHandle(forReadingFrom: item)
            defer { try? file.close() }
            var hash = SHA256()
            while let block = try file.read(upToCount: 1024 * 1024), !block.isEmpty {
                hash.update(data: block)
            }
            field(hex(hash.finalize()))
        default: throw Failure("Необычный тип файла: \(item.path)")
        }
    }
    try visit(root, "", 0)
    return hex(digest.finalize())
}

@discardableResult
func systemTool(_ name: String, _ args: [String], busyCheck: Bool = false) throws -> String {
    let task = Process(), pipe = Pipe()
    task.executableURL = URL(fileURLWithPath: name)
    task.arguments = args
    task.standardOutput = pipe
    task.standardError = pipe
    task.standardInput = FileHandle.nullDevice
    task.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"]
    try task.run()
    let output = pipe.fileHandleForReading.readDataToEndOfFile()
    task.waitUntilExit()
    let message = String(decoding: output.prefix(1500), as: UTF8.self)
    try check(task.terminationReason == .exit, "Ошибка \(name)")
    if busyCheck {
        try check(task.terminationStatus == 1 && output.isEmpty,
                  "Файл занят или lsof не смог проверить процессы: \(message)")
    } else {
        try check(task.terminationStatus == 0, "\(name): \(message)")
    }
    return String(decoding: output, as: UTF8.self)
}

extension Target {
    func ensureIdle() throws {
        let items = desktop ? [executable.path, backend.path] : [root.path]
        try systemTool("/usr/sbin/lsof", ["-nP", "-t"] + items, busyCheck: true)
    }

    func checkVault() throws {
        try requirePath(vault, directory: true)
        let a = try attributes(vault)
        try check(a[.ownerAccountID] as? UInt32 == geteuid() && a[.posixPermissions] as? Int == 0o700,
                  "Проверьте владельца и права (0700): \(vault.path)")
    }

    func backup(_ digest: String) -> Path {
        vault.child(digest).child(root.lastPathComponent)
    }

    func original(_ current: String, checking candidate: Target) throws -> (Path, String, Bool) {
        try checkVault()
        let dir = vault.child(current)
        let bytes = try read(dir.child("record.json"), limit: 8192)
        let record = try JSONDecoder().decode(Record.self, from: bytes)
        let file = backup(current)
        try check((record.version == 1 || (record.version == 2 && desktop)) && record.path == root.path && record.patched == current,
                  "Журнал от другой версии или установки")
        let saved = try Target(file)
        try check(try fingerprint(file) == record.original, "Повреждена резервная копия")
        try saved.verify()
        let native = try saved.inspect().1
        try check(!native.patched && sha(native.transformed()) == record.payload,
                  "Оригинал не соответствует правилу патча")
        let serverOnly = record.version == 2
        if serverOnly {
            try candidate.verifyServerChange(original: native, originalTree: record.original)
        } else {
            try candidate.verify()
        }
        return (file, record.original, serverOnly)
    }

    // The vendor's seal describes the original server. Verify it on the pristine
    // backup, then prove every other resource and executable is still identical.
    func verifyServerChange(original: Native, originalTree: String) throws {
        try check(desktop, "Неверный режим журнала")
        try verify(backendOnly: true)
        let actual = try Native(read(backend, limit: 512 << 20))
        let expected = original.transformed()
        try check(actual.patched && actual.arch == original.arch && actual.hits == original.hits &&
                  actual.stableHeader == original.stableHeader && actual.content == original.content &&
                  actual.bytes[actual.content] == expected[original.content],
                  "Содержимое backend отличается от плана")
        try check(try fingerprint(root, originalServerHash: sha(original.bytes)) == originalTree,
                  "Кроме language_server изменились другие файлы Desktop")
    }
}

private struct Record: Codable {
    let version: Int
    let path, original, patched, payload: String
}

struct Plan {
    let target: Target
    let before: String
    let restoring: Bool
    let payload: String
    let backup: Path?
    let signer: DesktopSigner?
    let serverOnly: Bool

    static func inspect(_ target: Target, _ command: String, signer: DesktopSigner? = nil) throws -> Plan? {
        let (label, native) = try target.inspect()
        let state = native.patched ? "изменён" : "оригинальная сигнатура"
        print("\(label) · \(native.arch) · \(state) · совпадений: \(native.hits.count)")
        print("SHA-256 backend: \(sha(native.bytes))")
        let payload = sha(native.transformed())
        if !native.patched && command != "status" && command != "restore" {
            print("SHA-256 после замены до локальной подписи: \(payload)")
        }
        let writingDesktop = target.desktop && !native.patched && ["plan", "apply"].contains(command)
        var serverOnly = writingDesktop && signer == nil
        if serverOnly { print(Target.notice) }
        if !native.patched { try target.verify() }
        if writingDesktop, let signer {
            try signer.checkAvailable()
            try target.checkTeam(original: true)
        }
        if try exists(target.vault) { try target.checkVault() }
        let restore = command == "restore"
        if !native.patched && (restore || command == "status") {
            if target.desktop && command == "status" {
                print("Режим по умолчанию — только language_server, без сертификата.")
            }
            print("Подпись подтверждена. Восстановление не требуется.")
            return nil
        }
        let before = try fingerprint(target.root)
        var backup: Path?
        var expected = payload
        if native.patched {
            let (saved, digest, single) = try target.original(before, checking: target)
            serverOnly = single
            if single { print("Проверены backend и остальные файлы по оригиналу. Внешняя подпись .app не соответствует изменённому ресурсу.") }
            backup = saved
            expected = digest
            print("Резервная копия проверена: \(saved.path)")
            if !restore {
                if target.desktop && !single { try target.checkTeam(original: false) }
                return nil
            }
        }
        print(restore ? "Вернуть оригинал: \(expected)" : "Копия: \(target.vault.path)")
        try target.ensureIdle()
        return Plan(target: target, before: before, restoring: restore, payload: expected, backup: backup, signer: signer, serverOnly: serverOnly)
    }

    func validateCurrent() throws {
        try requirePath(target.root, directory: target.desktop)
        try target.checkVault()
        try check(try fingerprint(target.root) == before, "Установка изменилась после проверки")
        try target.ensureIdle()
    }
}

private final class Lock {
    let fd: Int32
    init(_ target: Target) throws {
        if mkdir(target.vault.path, 0o700) != 0 && errno != EEXIST {
            throw Failure("Не создать каталог копий: \(String(cString: strerror(errno)))")
        }
        try target.checkVault()
        let file = target.vault.child("write.lock")
        let handle = open(file.path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
        guard handle >= 0 else { throw Failure("Не открыть блокировку") }
        do {
            try requirePath(file)
            try check(flock(handle, LOCK_EX | LOCK_NB) == 0, "Уже запущена другая операция")
        } catch {
            close(handle)
            throw error
        }
        fd = handle
    }
    deinit { close(fd) }
}

private final class Stage {
    let plan: Plan
    let directory, file: Path
    var after = ""
    var preserve = false

    init(_ plan: Plan) throws {
        self.plan = plan
        directory = plan.target.vault.child(UUID().uuidString)
        file = directory.child(plan.target.root.lastPathComponent)
        try fm.createDirectory(at: directory, withIntermediateDirectories: false)
    }

    deinit { if !preserve { try? fm.removeItem(at: directory) } }

    func prepare() throws {
        let source = plan.target
        try fm.copyItem(at: plan.backup ?? source.root, to: file)
        let staged = try Target(file)
        if plan.restoring {
            try check(try fingerprint(file) == plan.payload, "Ошибка копирования оригинала")
            try staged.verify()
            after = plan.payload
            return
        }
        try check(try fingerprint(file) == plan.before, "Изменение при копировании")
        let native = try staged.inspect().1
        let changed = native.transformed()
        try check(!native.patched && sha(changed) == plan.payload, "План устарел")
        let handle = try FileHandle(forWritingTo: staged.backend)
        try handle.write(contentsOf: changed)
        try handle.synchronize()
        try handle.close()
        try staged.sign(using: plan.signer)
        let patched = try staged.inspect().1
        try check(patched.patched && native.hits == patched.hits, "Не подтверждена замена")
        for key in ["https_proxy", "HTTPS_PROXY"] {
            try check(try native.bytes.matches(key) == patched.bytes.matches(key), "Изменены proxy-поля")
        }
        after = try fingerprint(file)
        let archive = source.vault.child(after)
        if try !exists(archive) {
            let tmp = source.vault.child(UUID().uuidString)
            try fm.createDirectory(at: tmp, withIntermediateDirectories: false)
            defer { try? fm.removeItem(at: tmp) }
            let copy = tmp.child(source.root.lastPathComponent)
            try fm.copyItem(at: source.root, to: copy)
            try check(try fingerprint(copy) == plan.before, "Копия отличается от оригинала")
            let record = Record(version: plan.serverOnly ? 2 : 1, path: source.root.path, original: plan.before,
                                patched: after, payload: plan.payload)
            try JSONEncoder().encode(record).write(to: tmp.child("record.json"), options: .withoutOverwriting)
            try check(renamex_np(tmp.path, archive.path, UInt32(RENAME_EXCL)) == 0,
                      "Не удалось сохранить резервную копию")
        }
        let (_, digest, single) = try source.original(after, checking: staged)
        try check(digest == plan.before && single == plan.serverOnly, "Конфликт резервных копий")
    }

    func swap() throws {
        let live = plan.serverOnly ? plan.target.backend : plan.target.root
        let ready = plan.serverOnly ? file.child(Target.serverPath) : file
        if plan.serverOnly {
            try requirePath(live)
            try requirePath(ready)
        }
        if renamex_np(live.path, ready.path, UInt32(RENAME_SWAP)) != 0 {
            throw Failure("Атомарный обмен: \(String(cString: strerror(errno)))")
        }
    }
}

func execute(_ plans: [Plan]) throws {
    let locks = try plans.map { try Lock($0.target) }
    defer { withExtendedLifetime(locks) {} }
    let stages = try plans.map { try Stage($0) }
    for stage in stages { try stage.prepare() }
    var committed = [Stage]()
    do {
        for stage in stages {
            let plan = stage.plan
            try plan.validateCurrent()
            try check(try fingerprint(stage.file) == stage.after, "Подмена подготовленного файла")
            try stage.swap()
            committed.append(stage)
            try check(try fingerprint(stage.file) == plan.before, "Гонка при замене")
            try check(try fingerprint(plan.target.root) == stage.after, "Ошибка проверки записи")
            // The tree hash above binds the live files to the checked stage.
            try plan.target.verify(backendOnly: plan.serverOnly && !plan.restoring)
            if !plan.restoring && plan.target.desktop && !plan.serverOnly {
                try plan.target.checkTeam(original: false)
            }
        }
        for stage in stages {
            print("Готово: \(stage.plan.target.root.path) · SHA-256 дерева: \(stage.after)")
        }
    } catch {
        var retained = [String]()
        for stage in committed.reversed() {
            do {
                try check(try fingerprint(stage.plan.target.root) == stage.after, "Изменение при откате")
                try stage.swap()
            } catch {
                stage.preserve = true
                retained.append(stage.file.path)
            }
        }
        if !retained.isEmpty { throw Failure("\(error). Нужен ручной откат из \(retained)") }
        if !committed.isEmpty { throw Failure("\(error). Предыдущие изменения отменены.") }
        throw error
    }
}
