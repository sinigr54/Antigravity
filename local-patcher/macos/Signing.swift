import Foundation
import Security

// Signature validity and dyld library validation are separate requirements.
// Only an explicit identity can ever re-sign the Electron application.
struct DesktopSigner {
    let fingerprint: String

    init(_ value: String) throws {
        try check(value.utf8.count == 40 && value.utf8.allSatisfy {
            (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0)
        }, "Укажите точный отпечаток сертификата Apple Development (40 hex)")
        fingerprint = value.uppercased()
    }

    func checkAvailable() throws {
        let result = try systemTool("/usr/bin/security", ["find-identity", "-v", "-p", "codesigning"])
        let matches = result.split(separator: "\n").filter {
            $0.contains(" \(fingerprint) \"Apple Development: ") && !$0.contains("CSSMERR")
        }
        try check(matches.count == 1, "Сертификат Apple Development не найден или недействителен")
    }
}

extension Target {
    static let notice = "Меняется только language_server. Подписи Desktop и Electron остаются исходными. Хеш ресурса в подписи пакета .app перестанет совпадать. macOS может отказать в запуске."


    // Ordered from leaves to their enclosing bundles. Reject unknown layouts
    // rather than signing arbitrary code found by a recursive traversal.
    func components() throws -> [Path] {
        let frameworks = root.child("Contents/Frameworks")
        try requirePath(frameworks, directory: true)
        let libraries = ["libffmpeg.dylib", "libvk_swiftshader.dylib"]
        let bundles = ["Mantle", "ReactiveObjC", "Squirrel", "Electron Framework"].map { $0 + ".framework" }
            + ["", " (GPU)", " (Plugin)", " (Renderer)"].map { "Antigravity Helper" + $0 + ".app" }
        let current = try fm.contentsOfDirectory(atPath: frameworks.path)
        try check(Set(current) == Set(bundles), "Неизвестная структура Contents/Frameworks")
        let libDir = frameworks.child("Electron Framework.framework/Versions/A/Libraries")
        let files = libraries.map { libDir.child($0) }
        for path in files { try requirePath(path) }
        let containers = bundles.map { frameworks.child($0) }
        for path in containers { try requirePath(path, directory: true) }
        return files + containers + [backend, root]
    }

    func checkTeam(original: Bool) throws {
        var expected: String? = original ? "EQHXZ8M8AV" : nil
        for item in try components() {
            var code: SecStaticCode?
            let result = SecStaticCodeCreateWithPath(item as CFURL, [], &code)
            guard result == errSecSuccess, let code else { throw Failure("Нет кода: \(item.path)") }
            var raw: CFDictionary?
            let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
            guard SecCodeCopySigningInformation(code, flags, &raw) == errSecSuccess,
                  let info = raw as? [String: Any],
                  let team = info[kSecCodeInfoTeamIdentifier as String] as? String, !team.isEmpty else {
                throw Failure("Нет Team ID: \(item.path). Для старого патча выполните restore.")
            }
            if expected == nil { expected = team }
            try check(team == expected, "Разные Team ID: \(item.path). Для старого патча выполните restore.")
            if item == root {
                let options = (info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
                try check(options & 0x10000 != 0, "Desktop без Hardened Runtime не поддерживается")
            }
        }
    }

    func sign(using signer: DesktopSigner?) throws {
        let items: [Path]
        let identity: String
        if desktop, let signer {
            identity = signer.fingerprint
            items = try components()
        } else {
            identity = "-"
            items = [backend]
        }
        for item in items {
            try systemTool("/usr/bin/codesign", ["--force", "--sign", identity, "--timestamp=none",
                "--preserve-metadata=identifier,entitlements,flags,runtime", item.path])
        }
        try verify(backendOnly: desktop && signer == nil)
        if desktop && signer != nil { try checkTeam(original: false) }
    }
}
