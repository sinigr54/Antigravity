import Foundation
import CryptoKit
import Security

struct Failure: Error, CustomStringConvertible {
    let description: String
    init(_ reason: String) { description = reason }
}

func check(_ value: Bool, _ reason: String) throws {
    if !value { throw Failure(reason) }
}

let fm = FileManager.default
typealias Path = URL
extension URL {
    func child(_ name: String) -> URL { appendingPathComponent(name, isDirectory: false) }
    var parent: URL { deletingLastPathComponent() }
}

func attributes(_ path: Path) throws -> [FileAttributeKey: Any] {
    try fm.attributesOfItem(atPath: path.path)
}

func exists(_ path: Path) throws -> Bool {
    var info = stat()
    if lstat(path.path, &info) == 0 { return true }
    if errno == ENOENT { return false }
    throw Failure("\(path.path): \(String(cString: strerror(errno)))")
}

func requirePath(_ path: Path, directory: Bool = false) throws {
    var p = path
    var expected: FileAttributeType = directory ? .typeDirectory : .typeRegular
    while p.path != "/" {
        let a = try attributes(p)
        try check(a[.type] as? FileAttributeType == expected, "Ссылка или неверный тип: \(p.path)")
        if expected == .typeRegular {
            try check(a[.referenceCount] as? Int == 1, "Hard link: \(p.path)")
        }
        p = p.parent
        expected = .typeDirectory
    }
}

func read(_ p: Path, limit: Int) throws -> Data {
    try requirePath(p)
    let f = try FileHandle(forReadingFrom: p)
    defer { try? f.close() }
    let length = try f.seekToEnd()
    try check(length > 0 && length <= limit, "Недопустимый размер: \(p.path)")
    try f.seek(toOffset: 0)
    let bytes = try f.read(upToCount: Int(length) + 1) ?? Data()
    try check(bytes.count == length, "Файл изменился при чтении")
    return bytes
}

func hex(_ digest: SHA256.Digest) -> String {
    digest.map { String(format: "%02x", $0) }.joined()
}
func sha(_ data: Data) -> String { hex(SHA256.hash(data: data)) }

extension Data {
    func word(_ offset: Int) -> Int {
        // All callers bound the containing structure first. Files are little endian.
        (0..<4).reduce(0) { $0 | (Int(self[offset + $1]) << (8 * $1)) }
    }
    func containsText(_ text: String) -> Bool { range(of: Data(text.utf8)) != nil }
    func matches(_ text: String) throws -> [Range<Int>] {
        let needle = Data(text.utf8)
        var hits = [Range<Int>]()
        var start = 0
        while let r = range(of: needle, in: start..<count) {
            try check(hits.count < 4096, "Слишком много совпадений")
            hits.append(r)
            start = r.upperBound
        }
        return hits
    }
}

// Restrict the existing Windows native rule to data sections of thin Mach-O executables.
// Never rewrite a load command, instruction, or embedded signature.
struct Native {
    static let original = "ineligible"
    static let replacement = "inexigible"
    let bytes: Data
    let arch: String
    let hits: [Range<Int>]
    let patched: Bool
    let content: Range<Int>
    let stableHeader: Data

    init(_ data: Data) throws {
        bytes = data
        try check(data.count >= 32 && data.word(0) == 0xfeedfacf && data.word(12) == 2,
                  "Требуется тонкий Mach-O 64 MH_EXECUTE")
        switch data.word(4) {
        case 0x0100000c: arch = "arm64"
        case 0x01000007: arch = "x86_64"
        default: throw Failure("Неизвестный CPU Mach-O")
        }
        let end = 32 + data.word(20), count = data.word(16)
        try check(end <= data.count && end <= 8 << 20 && count > 0 && count <= 4096, "Повреждён Mach-O")
        // Signing can resize __LINKEDIT and the signature blob. Everything
        // else in the header, including all offsets and load paths, must match.
        var header = data.subdata(in: 0..<end)
        var cursor = 32, areas = [Range<Int>]()
        var signature: Int?
        for _ in 0..<count {
            try check(cursor + 8 <= end, "Обрезанная команда Mach-O")
            let cmd = data.word(cursor), size = data.word(cursor + 4)
            try check(size >= 8 && size % 8 == 0 && cursor + size <= end, "Неверная команда Mach-O")
            if cmd == 0x19 { // LC_SEGMENT_64
                try check(size >= 72, "Обрезанный сегмент")
                let segmentName = data[(cursor+8)..<(cursor+24)].prefix { $0 != 0 }
                if segmentName.elementsEqual("__LINKEDIT".utf8) {
                    header.resetBytes(in: (cursor+32)..<(cursor+40))
                    header.resetBytes(in: (cursor+48)..<(cursor+56))
                }
                let n = data.word(cursor + 64)
                try check(72 + 80 * n == size, "Неверная таблица секций")
                for i in 0..<n {
                    let s = cursor + 72 + i * 80
                    let name = String(decoding: data[s..<(s+16)].prefix { $0 != 0 }, as: UTF8.self)
                    let segment = String(decoding: data[(s+16)..<(s+32)].prefix { $0 != 0 }, as: UTF8.self)
                    guard (segment == "__TEXT" && ["__rodata", "__cstring"].contains(name)) ||
                          (segment == "__DATA_CONST" && name == "__go_type") else { continue }
                    let start = data.word(s + 48), length = data.word(s + 40)
                    try check(data.word(s + 44) == 0 && start >= end && start + length <= data.count,
                              "Секция за границей Mach-O")
                    areas.append(start..<(start+length))
                }
            } else if cmd == 0x1d { // LC_CODE_SIGNATURE
                try check(size == 16 && signature == nil, "Неверная команда подписи")
                let off = data.word(cursor + 8), length = data.word(cursor + 12)
                try check(length > 0 && off + length == data.count, "Повреждён блок подписи")
                header.resetBytes(in: (cursor+12)..<(cursor+16))
                signature = off
            }
            cursor += size
        }
        guard let signature, cursor == end, areas.allSatisfy({ $0.upperBound <= signature }) else {
            throw Failure("Неподдерживаемая структура Mach-O или отсутствует подпись")
        }
        try check(end <= signature, "Область подписи перекрывает команды Mach-O")
        stableHeader = header
        content = end..<signature
        try check(data.containsText("antigravity") && data.containsText("google.golang.org"),
                  "Не распознан backend Antigravity")
        try check(!data.containsText("AG_LS_PROXY"), "Обнаружен сторонний патч")
        let before = try data.matches(Self.original), after = try data.matches(Self.replacement)
        try check(before.isEmpty != after.isEmpty, "Нет сигнатуры или смешанное состояние")
        patched = before.isEmpty
        hits = patched ? after : before
        for hit in hits {
            try check(areas.contains { $0.lowerBound <= hit.lowerBound && hit.upperBound <= $0.upperBound },
                      "Сигнатура вне известных секций данных")
        }
    }

    func transformed() -> Data {
        var out = bytes
        if !patched {
            for hit in hits { out.replaceSubrange(hit, with: Self.replacement.utf8) }
        }
        return out
    }
}

typealias Object = [String: Any]

func validateShell(_ data: Data, expected: String?) throws {
    let invalid = Failure("Повреждён app.asar")
    guard data.count >= 16, data.word(0) == 4 else { throw invalid }
    let header = data.word(4), size = data.word(12), base = 8 + header
    guard header >= 8, header <= 8 << 20, header % 4 == 0, base <= data.count,
          data.word(8) == header - 4, (0...3).contains(header - 8 - size) else { throw invalid }
    let json = data.subdata(in: 16..<(16+size))
    if let expected { try check(sha(json) == expected, "Неверный SHA-256 заголовка ASAR") }
    guard var node = try JSONSerialization.jsonObject(with: json) as? Object else { throw invalid }
    for part in ["dist", "main.js", ""] {
        guard node["link"] == nil, node["unpacked"] == nil || (node["unpacked"] as? Bool == false) else {
            throw Failure("ASAR с внешней ссылкой")
        }
        if !part.isEmpty {
            guard let files = node["files"] as? Object, let next = files[part] as? Object else { throw invalid }
            node = next
        }
    }
    guard node["files"] == nil, let n = node["size"] as? Int, (1...64 << 20).contains(n),
          let raw = node["offset"] as? String, raw.utf8.allSatisfy({ (48...57).contains($0) }),
          let offset = Int(raw), offset <= data.count - base - n else { throw invalid }
    let entry = data.subdata(in: (base+offset)..<(base+offset+n))
    if let integrity = node["integrity"] {
        guard let fields = integrity as? Object, fields["algorithm"] as? String == "SHA256",
              fields["hash"] as? String == sha(entry) else { throw invalid }
    }
    let blocked = ["_handleAuthErrorResponse", "getUserStatus", "\"AUTH_SUCCESS\"", "\"SET_INELIGIBLE\"",
                   "AG_PROXY_HOOK", "/*[AG_PATCHED]*/", "/*[AG_EXT_PATCHED]*/", "// UNLOCKED", "AG_LS_PROXY"]
    guard let text = String(data: entry, encoding: .utf8), text.contains("./languageServer"),
          text.contains("./ipcHandlers"), !blocked.contains(where: text.contains) else {
        throw Failure("Неизвестная или изменённая оболочка Desktop")
    }
}

struct Target {
    let root: Path
    let desktop: Bool
    static let serverPath = "Contents/Resources/bin/language_server"
    var backend: Path { desktop ? root.child(Self.serverPath) : root }
    var executable: Path { desktop ? root.child("Contents/MacOS/Antigravity") : root }
    var vault: Path { root.parent.child(".\(root.lastPathComponent).ag-local-backups") }

    init(_ path: Path) throws {
        root = path
        desktop = path.pathExtension == "app"
        try check(desktop || path.lastPathComponent == "agy", "Укажите Antigravity.app или agy")
        try check(!path.parent.pathComponents.contains(where: { $0.hasSuffix(".app") }),
                  "Нельзя менять отдельные файлы внутри .app")
        try requirePath(path, directory: desktop)
    }

    func inspect() throws -> (String, Native) {
        var label = "CLI agy"
        if desktop {
            let contents = root.child("Contents")
            let info = try read(contents.child("Info.plist"), limit: 2 << 20)
            guard let plist = try PropertyListSerialization.propertyList(from: info, format: nil) as? Object,
                  plist["CFBundleIdentifier"] as? String == "com.google.antigravity",
                  plist["CFBundleExecutable"] as? String == "Antigravity",
                  let version = plist["CFBundleShortVersionString"] as? String else {
                throw Failure("Неизвестный Info.plist")
            }
            try requirePath(executable)
            let resources = contents.child("Resources")
            try check(try !exists(resources.child("app")), "Каталог app перекрывает ASAR")
            var expected: String?
            if let raw = plist["ElectronAsarIntegrity"] {
                guard let table = raw as? Object, let value = table["Resources/app.asar"] as? Object,
                      value["algorithm"] as? String == "SHA256", let hash = value["hash"] as? String else {
                    throw Failure("Неверный ElectronAsarIntegrity")
                }
                expected = hash
            }
            try validateShell(read(resources.child("app.asar"), limit: 128 << 20), expected: expected)
            label = "Desktop \(version), modular ASAR"
        }
        try requirePath(backend)
        try check(fm.isExecutableFile(atPath: backend.path), "Нет права выполнения")
        return (label, try Native(read(backend, limit: 512 << 20)))
    }

    func verify(backendOnly: Bool = false) throws {
        // Do not request network access for trust evaluation.
        for item in desktop && !backendOnly ? [backend, root] : [backend] {
            var code: SecStaticCode?
            let created = SecStaticCodeCreateWithPath(item as CFURL, [], &code)
            guard created == errSecSuccess, let code else { throw Failure("Нет подписи: \(item.path)") }
            let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate | kSecCSCheckNestedCode)
            let status = SecStaticCodeCheckValidity(code, flags, nil)
            try check(status == errSecSuccess, "Подпись не подтверждена (\(status)): \(item.path)")
        }
    }
}
