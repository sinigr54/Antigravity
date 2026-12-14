"""Offline black-box tests. No client installation, account or network required."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import unittest

MAC = Path(__file__).resolve().parents[1]
ROOT = MAC.parents[1]
TOOL = ROOT / "target/macos/ag-local-patch"
SHELL = b'require("./languageServer");require("./ipcHandlers")'


def sign(path):
    subprocess.run(["/usr/bin/codesign", "-f", "-s", "-", "--timestamp=none", path],
                   check=True, capture_output=True)


def asar(script=SHELL, **changes):
    entry = dict(size=len(script), offset="0")
    entry.update(changes)
    tree = {"files": {"dist": {"files": {"main.js": entry}}}}
    header = json.dumps(tree).encode()
    padded = header + bytes(-len(header) % 4)
    return struct.pack("<4I", 4, len(padded)+8, len(padded)+4, len(header)) + padded + script


def hashes(root):
    return {p.relative_to(root): hashlib.sha256(p.read_bytes()).digest()
            for p in root.rglob("*") if p.is_file()}


def legacy_digest(root):
    digest = hashlib.sha256()

    def field(value):
        digest.update(value.encode() + b"\0")

    def visit(p, relative):
        field(relative)
        field(str(stat.S_IMODE(p.lstat().st_mode)))
        if p.is_file():
            field("file")
            field(hashlib.sha256(p.read_bytes()).hexdigest())
        else:
            field("directory")
            for child in sorted(p.iterdir()):
                visit(child, relative + "/" + child.name)

    visit(root, "")
    return digest.hexdigest()


class MacTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.binary = Path(tmp.name) / "fixture"
        src = (b'#include <stdio.h>\nint main(void){puts("antigravity google.golang.org '
               b'ineligible ineligibleField HTTPS_PROXY https_proxy");}')
        subprocess.run(["/usr/bin/clang", "-x", "c", "-", "-o", cls.binary], input=src, check=True)
        sign(cls.binary)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="тест с пробелом ")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.cli = self.base / "agy"
        self.vault = self.base / ".agy.ag-local-backups"
        shutil.copy2(self.binary, self.cli)

    def call(self, *args, path=None, ok=True):
        p = subprocess.run([TOOL, *args, "--path", path or self.cli], capture_output=True,
                           stdin=subprocess.DEVNULL, text=True, timeout=30)
        self.assertEqual(p.returncode, 0 if ok else 1, p.stdout + p.stderr)
        return p.stdout + p.stderr

    def desktop(self):
        app = self.base / "Antigravity.app"
        contents = app / "Contents"
        self.resources = contents / "Resources"
        (self.resources / "bin").mkdir(parents=True)
        (contents / "MacOS").mkdir()
        shutil.copy2(self.binary, contents / "MacOS/Antigravity")
        shutil.copy2(self.binary, self.resources / "bin/language_server")
        self.archive = self.resources / "app.asar"
        self.archive.write_bytes(asar())
        (contents / "Info.plist").write_bytes(plistlib.dumps(dict(
            CFBundleIdentifier="com.google.antigravity", CFBundleExecutable="Antigravity",
            CFBundlePackageType="APPL", CFBundleShortVersionString="2.23.0")))
        sign(app)
        return app

    def test_native_contract_with_rust(self):
        rust = (MAC.parent / "patches.rs").read_text()
        swift = (MAC / "Inspection.swift").read_text()
        for name, prop in [("NATIVE_ORIGINAL", "original"), ("NATIVE_PATCHED", "replacement")]:
            value = re.search(r'const ' + name + r': &\[u8\] = b"([^"]+)"', rust)[1]
            self.assertIn(f'static let {prop} = "{value}"', swift)
        self.assertIn('b"AG_LS_PROXY"', rust)
        discovery = (MAC.parent / "discovery.rs").read_text()
        rules = discovery.split("fn modern_desktop", 1)[1].split("fn read_text_bounded", 1)[0]
        for literal in re.findall(r'"(?:\\.|[^"\\])*"', rules):
            self.assertIn(literal, swift)

    def test_read_only_and_confirmation(self):
        before = hashes(self.base)
        self.call("status")
        self.call("plan")
        self.call("apply", ok=False)
        self.call("status", "--yes", ok=False)
        self.call("restore", "apply", ok=False)
        self.assertEqual(hashes(self.base), before)
        self.assertFalse(self.vault.exists())

    def test_cli_idempotent_and_exact_restore(self):
        before = self.cli.read_bytes()
        self.call("apply", "--yes")
        patched = self.cli.read_bytes()
        self.assertEqual(patched.count(b"inexigible"), 2)
        for key in (b"https_proxy", b"HTTPS_PROXY"):
            self.assertEqual(before.index(key), patched.index(key))
        self.assertTrue(os.access(self.cli, os.X_OK))
        self.call("apply", "--yes")
        self.assertEqual(patched, self.cli.read_bytes())
        self.call("restore", "--yes")
        self.call("restore", "--yes")
        self.assertEqual(before, self.cli.read_bytes())
        self.call("apply", "--yes")
        self.assertEqual(len(list(self.vault.glob("*/record.json"))), 1)

    def test_desktop_only_server_changes(self):
        app = self.desktop()
        original = hashes(app)
        server = self.resources / "bin/language_server"
        key = server.relative_to(app)
        inodes = {p: (app/p).stat().st_ino for p in original if p != key}
        self.assertIn("без сертификата", self.call("status", path=app))
        self.assertIn("только language_server", self.call("plan", path=app))
        vault = self.base / ".Antigravity.app.ag-local-backups"
        self.assertFalse(vault.exists())
        self.call("apply", "--yes", path=app)
        patched = hashes(app)
        self.assertEqual({k for k in original if patched[k] != original[k]}, {key})
        self.assertEqual(set(patched), set(original))
        self.assertEqual(inodes, {p: (app/p).stat().st_ino for p in inodes})
        self.assertEqual(server.read_bytes().count(b"inexigible"), 2)
        self.assertIn("Внешняя подпись", self.call("status", path=app))
        self.call("apply", "--yes", path=app)
        self.assertEqual(patched, hashes(app))
        records = list(vault.glob("*/record.json"))
        self.assertEqual(len(records), 1)
        self.assertEqual(json.loads(records[0].read_text())["version"], 2)
        self.assertEqual(original, hashes(records[0].parent/app.name))
        self.call("restore", "--yes", path=app)
        self.assertEqual(original, hashes(app))
        self.assertEqual(inodes, {p: (app/p).stat().st_ino for p in inodes})
        self.call("status", path=app)
        self.call("restore", "--yes", path=app)
        self.assertEqual(original, hashes(app))

    def test_desktop_reject_other_resource_even_with_reindexed_record(self):
        app = self.desktop()
        self.call("apply", "--yes", path=app)
        (self.resources / "extra").write_bytes(b"unexpected file")
        self.reindex(app)
        before = hashes(app)
        for command in ("status", "restore", "apply"):
            self.assertIn("другие файлы", self.call(command, path=app, ok=False))
        self.assertEqual(hashes(app), before)

    def reindex(self, app):
        record = next((self.base/".Antigravity.app.ag-local-backups").glob("*/record.json"))
        data = json.loads(record.read_text())
        data["patched"] = legacy_digest(app)
        record.write_text(json.dumps(data))
        record.parent.rename(record.parent.parent/data["patched"])

    def test_desktop_reject_resigned_foreign_change(self):
        app = self.desktop()
        self.call("apply", "--yes", path=app)
        server = self.resources / "bin/language_server"
        server.write_bytes(server.read_bytes().replace(b"Field", b"Other"))
        sign(server)
        self.reindex(app)
        self.assertIn("отличается от плана", self.call("status", path=app, ok=False))

    def test_desktop_reject_resigned_load_command_change(self):
        app = self.desktop()
        self.call("apply", "--yes", path=app)
        server = self.resources / "bin/language_server"
        data = bytearray(server.read_bytes())
        cursor = 32
        for _ in range(struct.unpack_from("<I", data, 16)[0]):
            command, size = struct.unpack_from("<II", data, cursor)
            if command == 0x1b:  # LC_UUID
                data[cursor+8] ^= 1
                break
            cursor += size
        else:
            self.fail("Fixture has no UUID")
        server.write_bytes(data)
        sign(server)
        self.reindex(app)
        self.assertIn("отличается от плана", self.call("status", path=app, ok=False))

    def test_desktop_missing_journal_blocks_restore(self):
        app = self.desktop()
        self.call("apply", "--yes", path=app)
        before = hashes(app)
        next((self.base/".Antigravity.app.ag-local-backups").glob("*/record.json")).unlink()
        self.call("restore", "--yes", path=app, ok=False)
        self.assertEqual(hashes(app), before)

    def test_desktop_corrupt_original_blocks_apply(self):
        app = self.desktop()
        (self.resources / "unexpected").write_bytes(b"x")
        before = hashes(app)
        self.assertIn("Подпись", self.call("apply", "--yes", path=app, ok=False))
        self.assertFalse((self.base/".Antigravity.app.ag-local-backups").exists())
        self.assertEqual(hashes(app), before)

    def test_desktop_signer_requires_explicit_identity_and_app(self):
        app = self.desktop()
        before = hashes(self.base)
        for bad in ("-", "Apple Development", "0"*39, "x"*40):
            self.call("apply", "--yes", "--identity", bad, path=app, ok=False)
        self.call("apply", "--yes", "--identity", "0"*40, path=app, ok=False)
        self.call("restore", "--yes", "--identity", "0"*40, path=app, ok=False)
        self.call("apply", "--yes", "--identity", "0"*40, path=self.cli, ok=False)
        self.assertEqual(before, hashes(self.base))

    def test_restore_v1_desktop_without_signer(self):
        app = self.desktop()
        original = hashes(app)
        saved = self.base / "saved.app"
        shutil.copytree(app, saved)
        server = self.resources / "bin/language_server"
        payload = server.read_bytes().replace(b"ineligible", b"inexigible")
        server.write_bytes(payload)
        sign(server)
        sign(app)
        current = legacy_digest(app)
        vault = self.base / ".Antigravity.app.ag-local-backups" / current
        vault.parent.mkdir(mode=0o700)
        vault.mkdir()
        record = dict(version=1, path=str(app), original=legacy_digest(saved),
                      patched=current, payload=hashlib.sha256(payload).hexdigest())
        (vault/"record.json").write_text(json.dumps(record))
        saved.rename(vault / app.name)
        self.assertNotEqual(original, hashes(app))
        self.call("restore", "--yes", path=app)
        self.assertEqual(original, hashes(app))
        self.assertEqual(original, hashes(vault / app.name))

    def test_asar_rejects_malformed_and_external(self):
        app = self.desktop()
        for data in (b"bad", asar(size=0), asar(offset=str(2**63-1)), asar(unpacked=True),
                     asar(link="file"), asar(size=10**9), asar(integrity={"hash":"wrong"})):
            self.archive.write_bytes(data)
            self.assertRegex(self.call("plan", path=app, ok=False), "ASAR|asar")

    def test_shadow_or_legacy_shell(self):
        app = self.desktop()
        for token in (b"AG_PROXY_HOOK", b"getUserStatus", b'"AUTH_SUCCESS"', b"// UNLOCKED"):
            self.archive.write_bytes(asar(SHELL+token))
            self.assertIn("оболочка", self.call("status", path=app, ok=False))
        (self.resources / "app").mkdir()
        self.assertIn("перекрывает", self.call("status", path=app, ok=False))

    def test_bad_or_unknown_binary(self):
        raw = self.cli.read_bytes()
        for data in (b"MZ", raw[:32], raw[:32] + bytes(8), raw.replace(b"ineligible", b"abcdefghij"),
                     raw.replace(b"ineligible", b"inexigible", 1),
                     raw.replace(b"HTTPS_PROXY", b"AG_LS_PROXY"),
                     raw.replace(b"antigravity", b"ANTIGRAVITY"),
                     raw[:16] + bytes([255])*4 + raw[20:]):
            self.cli.write_bytes(data)
            self.call("apply", "--yes", ok=False)
            self.assertEqual(self.cli.read_bytes(), data)
        self.assertFalse(self.vault.exists())

    def test_invalid_signature(self):
        self.cli.write_bytes(self.cli.read_bytes().replace(b"Field", b"field"))
        self.assertIn("Подпись", self.call("apply", "--yes", ok=False))
        self.assertFalse(self.vault.exists())

    def test_symlink_hardlink_and_ancestors(self):
        self.cli.unlink()
        self.cli.symlink_to(self.binary)
        self.call("status", ok=False)
        self.cli.unlink()
        shutil.copy2(self.binary, self.cli)
        alias = self.base / "alias"
        alias.symlink_to(self.base)
        self.call("status", path=alias/"agy", ok=False)
        os.link(self.cli, self.base / "hard")
        self.call("apply", "--yes", ok=False)

    def test_vault_link(self):
        self.vault.symlink_to(self.base)
        self.call("apply", "--yes", ok=False)
        self.assertFalse((self.base/"write.lock").exists())

    def test_lock(self):
        self.vault.mkdir(mode=0o700)
        with (self.vault/"write.lock").open("wb") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            self.assertIn("другая операция", self.call("apply", "--yes", ok=False))

    def test_batch_rollback(self):
        other = self.base / "other/agy"
        other.parent.mkdir()
        shutil.copy2(self.binary, other)
        driver = self.base / "transaction"
        subprocess.run(["/usr/bin/xcrun", "swiftc", MAC/"Inspection.swift", MAC/"Storage.swift", MAC/"Signing.swift",
                        MAC/"tests/Rollback.swift", "-o", driver], check=True, timeout=90)
        for first in (self.cli, self.desktop()):
            result = subprocess.run([driver, first, other], capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.cli.read_bytes(), self.binary.read_bytes())

    def test_backup_is_not_a_target(self):
        self.call("apply", "--yes")
        copy = next(self.vault.glob("*/agy"))
        self.call("apply", "--yes", path=copy, ok=False)
        self.assertEqual(copy.read_bytes(), self.binary.read_bytes())

    def test_busy(self):
        with self.cli.open("rb"):
            self.assertIn("занят", self.call("apply", "--yes", ok=False))
        self.assertFalse(self.vault.exists())

    def test_corrupt_backup(self):
        self.call("apply", "--yes")
        current = self.cli.read_bytes()
        next(self.vault.glob("*/agy")).write_bytes(b"broken")
        self.call("restore", "--yes", ok=False)
        self.assertEqual(current, self.cli.read_bytes())

    def test_tampered_record(self):
        self.call("apply", "--yes")
        current = self.cli.read_bytes()
        record = next(self.vault.glob("*/record.json"))
        data = json.loads(record.read_text())
        data["path"] += "x"
        record.write_text(json.dumps(data))
        self.call("restore", "--yes", ok=False)
        self.assertEqual(current, self.cli.read_bytes())

    def test_unknown_patch_no_adoption(self):
        self.cli.write_bytes(self.cli.read_bytes().replace(b"ineligible", b"inexigible"))
        sign(self.cli)
        self.call("apply", "--yes", ok=False)
        self.call("restore", "--yes", ok=False)
        self.assertFalse(self.vault.exists())

    def test_update_never_overwritten(self):
        self.call("apply", "--yes")
        self.cli.write_bytes(self.binary.read_bytes().replace(b"Field", b"Other"))
        sign(self.cli)
        updated = self.cli.read_bytes()
        self.call("restore", "--yes")
        self.assertEqual(updated, self.cli.read_bytes())
        self.call("apply", "--yes")
        self.assertEqual(len(list(self.vault.glob("*/record.json"))), 2)
        self.call("restore", "--yes")
        self.assertEqual(updated, self.cli.read_bytes())


if __name__ == "__main__":
    unittest.main(verbosity=2)
