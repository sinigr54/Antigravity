//! Verified, version-specific backups and guarded file replacement.
//! No process termination, registry changes, or network operations live here.

use crate::discovery::Target;
use crate::patches::{self, PatchKind, PatchState};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_FILE: u64 = 768 * 1024 * 1024;
const BACKUP_SUFFIX: &str = ".ag-local-backups";
static SERIAL: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Apply,
    Restore,
}

pub struct Prepared {
    pub path: PathBuf,
    kind: PatchKind,
    mode: Mode,
    before: Vec<u8>,
    after: Vec<u8>,
}

impl Prepared {
    pub fn before_hash(&self) -> String {
        sha256(&self.before)
    }

    pub fn after_hash(&self) -> String {
        sha256(&self.after)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    format: u32,
    tool: String,
    target: String,
    kind: String,
    original_sha256: String,
    patched_sha256: String,
    original_len: u64,
    patched_len: u64,
}

pub fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn kind_name(kind: PatchKind) -> &'static str {
    match kind {
        PatchKind::Native => "native-eligibility-v1",
        PatchKind::IdeJs => "ide-auth-v1",
    }
}

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

pub fn backup_dir(path: &Path) -> PathBuf {
    suffixed(path, BACKUP_SUFFIX)
}

/// Reject links/reparse points before following any path used for a write.
/// An alternate real path may be supplied explicitly for a junction-based install.
fn reject_links(path: &Path) -> Result<(), String> {
    for part in path.ancestors() {
        if part.as_os_str().is_empty() {
            continue;
        }
        match fs::symlink_metadata(part) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "Символическая ссылка не поддерживается: {}",
                        part.display()
                    ));
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if meta.file_attributes() & 0x400 != 0 {
                        return Err(format!(
                            "Reparse point не поддерживается: {}",
                            part.display()
                        ));
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("Не проверить путь {}: {e}", part.display())),
        }
    }
    Ok(())
}

fn canonical_target(path: &Path) -> Result<PathBuf, String> {
    reject_links(path)?;
    let path = fs::canonicalize(path).map_err(|e| format!("Не открыть {}: {e}", path.display()))?;
    if !path.is_file() {
        return Err(format!("Ожидался обычный файл: {}", path.display()));
    }
    Ok(path)
}

fn read_limited(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    reject_links(path)?;
    let file = File::open(path).map_err(|e| format!("Не прочитать {}: {e}", path.display()))?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > limit {
        return Err(format!(
            "Неподдерживаемый тип или размер файла: {}",
            path.display()
        ));
    }
    let mut data = Vec::with_capacity(meta.len() as usize);
    file.take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|e| format!("Ошибка чтения {}: {e}", path.display()))?;
    if data.len() as u64 > limit {
        return Err(format!("Файл вырос во время чтения: {}", path.display()));
    }
    Ok(data)
}

fn read_target(path: &Path) -> Result<Vec<u8>, String> {
    read_limited(path, MAX_FILE)
}

fn paths_for_record(path: &Path, patched_hash: &str) -> (PathBuf, PathBuf) {
    let dir = backup_dir(path);
    (
        dir.join(format!("{patched_hash}.original")),
        dir.join(format!("{patched_hash}.json")),
    )
}

/// The current bytes must match a known revision exactly; an app update can
/// never cause an older backup to be restored over the new version.
fn verified_original(path: &Path, kind: PatchKind, current: &[u8]) -> Result<Vec<u8>, String> {
    let current_hash = sha256(current);
    let (backup, record_path) = paths_for_record(path, &current_hash);
    let record_data = read_limited(&record_path, 64 * 1024).map_err(|e| {
        format!("Нет проверенного журнала для текущего патча. Автоматический откат запрещён. {e}")
    })?;
    let record: Record = serde_json::from_slice(&record_data)
        .map_err(|e| format!("Повреждён журнал {}: {e}", record_path.display()))?;
    let target = path.to_str().ok_or("Путь не представим в UTF-8")?;
    if record.format != 1
        || record.tool != "ag-local-patch"
        || record.target != target
        || record.kind != kind_name(kind)
        || record.patched_sha256 != current_hash
        || record.patched_len != current.len() as u64
    {
        return Err(format!(
            "Журнал не соответствует текущему файлу: {}",
            path.display()
        ));
    }
    let original = read_target(&backup)?;
    if original.len() as u64 != record.original_len
        || sha256(&original) != record.original_sha256
        || patches::inspect(kind, &original)? != PatchState::Original
        || patches::transform(kind, &original)? != current
    {
        return Err(format!(
            "Резервная копия не прошла проверку: {}",
            backup.display()
        ));
    }
    Ok(original)
}

pub fn describe(target: &Target) -> Result<String, String> {
    let path = canonical_target(&target.path)?;
    let data = read_target(&path)?;
    match patches::inspect(target.kind, &data)? {
        PatchState::Original => Ok("исходный файл; сигнатура поддерживается".into()),
        PatchState::Patched => {
            verified_original(&path, target.kind, &data)?;
            Ok("локальный патч применён; резервная копия проверена".into())
        }
        PatchState::ForeignPatch => Err(
            "Обнаружены изменения другого анлокера. Сначала восстановите чистые файлы клиента."
                .into(),
        ),
    }
}

pub fn prepare(target: &Target, mode: Mode) -> Result<Option<Prepared>, String> {
    let path = canonical_target(&target.path)?;
    let before = read_target(&path)?;
    let state = patches::inspect(target.kind, &before)?;
    let after = match (state, mode) {
        (PatchState::ForeignPatch, _) => {
            return Err(format!(
                "Другой патч в {}. Нужна чистая установка/штатный откат прежнего анлокера.",
                path.display()
            ));
        }
        (PatchState::Original, Mode::Restore) => return Ok(None),
        (PatchState::Original, Mode::Apply) => patches::transform(target.kind, &before)?,
        (PatchState::Patched, Mode::Apply) => {
            verified_original(&path, target.kind, &before)?;
            return Ok(None);
        }
        (PatchState::Patched, Mode::Restore) => verified_original(&path, target.kind, &before)?,
    };
    if before == after {
        return Err(format!(
            "План не содержит ожидаемого изменения: {}",
            path.display()
        ));
    }
    let expected_state = if mode == Mode::Apply {
        PatchState::Patched
    } else {
        PatchState::Original
    };
    if patches::inspect(target.kind, &after)? != expected_state {
        return Err(format!(
            "Результат не прошёл проверку сигнатур: {}",
            path.display()
        ));
    }
    Ok(Some(Prepared {
        path,
        kind: target.kind,
        mode,
        before,
        after,
    }))
}

fn write_new_verified(path: &Path, data: &[u8]) -> Result<(), String> {
    reject_links(path)?;
    match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(mut file) => {
            if let Err(error) = file.write_all(data).and_then(|_| file.sync_all()) {
                drop(file);
                let _ = fs::remove_file(path);
                return Err(format!("Не сохранить {}: {error}", path.display()));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("Не создать {}: {e}", path.display())),
    }
    if read_limited(path, MAX_FILE)? != data {
        return Err(format!(
            "Существующая/записанная копия отличается: {}",
            path.display()
        ));
    }
    Ok(())
}

fn save_backup(plan: &Prepared) -> Result<(), String> {
    if plan.mode == Mode::Restore {
        // Re-check immediately before the transaction, including the hash of
        // the original. Restore never writes a new record over an old one.
        if verified_original(&plan.path, plan.kind, &plan.before)? != plan.after {
            return Err("Резервная копия изменилась после подготовки".into());
        }
        return Ok(());
    }
    let dir = backup_dir(&plan.path);
    reject_links(&dir)?;
    match fs::create_dir(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && dir.is_dir() => {}
        Err(e) => {
            return Err(format!(
                "Не создать каталог резервных копий {}: {e}",
                dir.display()
            ))
        }
    }
    reject_links(&dir)?;
    let record = Record {
        format: 1,
        tool: "ag-local-patch".into(),
        target: plan
            .path
            .to_str()
            .ok_or("Путь не представим в UTF-8")?
            .into(),
        kind: kind_name(plan.kind).into(),
        original_sha256: plan.before_hash(),
        patched_sha256: plan.after_hash(),
        original_len: plan.before.len() as u64,
        patched_len: plan.after.len() as u64,
    };
    let (backup, record_path) = paths_for_record(&plan.path, &record.patched_sha256);
    write_new_verified(&backup, &plan.before)?;
    let json = serde_json::to_vec_pretty(&record).map_err(|e| e.to_string())?;
    write_new_verified(&record_path, &json)?;
    #[cfg(unix)]
    File::open(&dir)
        .and_then(|f| f.sync_all())
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn unique_sibling(path: &Path, purpose: &str) -> PathBuf {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
    suffixed(
        path,
        &format!(
            ".ag-local-{}-{timestamp}-{serial}.{purpose}",
            std::process::id()
        ),
    )
}

struct Staged(PathBuf);
impl Drop for Staged {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn stage(path: &Path, bytes: &[u8]) -> Result<Staged, String> {
    let temp = Staged(unique_sibling(path, "tmp"));
    reject_links(&temp.0)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp.0)
        .map_err(|e| format!("Не создать временный файл рядом с {}: {e}", path.display()))?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("Не записать временный файл: {e}"))?;
    drop(file);
    fs::set_permissions(
        &temp.0,
        fs::metadata(path).map_err(|e| e.to_string())?.permissions(),
    )
    .map_err(|e| format!("Не сохранить атрибуты файла: {e}"))?;
    if read_target(&temp.0)? != bytes {
        return Err("Проверка временного файла не пройдена".into());
    }
    Ok(temp)
}

fn ensure_unchanged(path: &Path, expected: &[u8]) -> Result<(), String> {
    if read_target(path)? != expected {
        return Err(format!("Файл изменился после проверки (возможно, обновляется клиент): {}. Повторите проверку после завершения обновления.", path.display()));
    }
    Ok(())
}

#[cfg(windows)]
fn replace_file(target: &Path, replacement: &Path, backup: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn ReplaceFileW(
            replaced: *const u16,
            replacement: *const u16,
            backup: *const u16,
            flags: u32,
            exclude: *mut std::ffi::c_void,
            reserved: *mut std::ffi::c_void,
        ) -> i32;
    }
    let wide = |p: &Path| {
        p.as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<u16>>()
    };
    let target = wide(target);
    let replacement = wide(replacement);
    let backup = wide(backup);
    // Preserve ACLs/attributes. Neither IGNORE_ACL_ERRORS nor IGNORE_MERGE_ERRORS
    // is set. All buffers remain alive for the entire synchronous API call.
    let result = unsafe {
        ReplaceFileW(
            target.as_ptr(),
            replacement.as_ptr(),
            backup.as_ptr(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if result == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn commit_file(
    path: &Path,
    temp: &Staged,
    before: &[u8],
    after: &[u8],
    rollback_current: &mut bool,
) -> Result<(), String> {
    *rollback_current = true;
    ensure_unchanged(path, before)?;
    reject_links(path)?;
    #[cfg(windows)]
    {
        let displaced = unique_sibling(path, "displaced");
        if displaced.exists() {
            return Err("Имя временной копии уже занято".into());
        }
        // Once the OS operation begins, the displaced file may belong to an
        // updater that raced with us. Do not restore the earlier planned bytes
        // until the displaced version itself has been verified.
        *rollback_current = false;
        if let Err(e) = replace_file(path, &temp.0, &displaced) {
            // Some ReplaceFile failure modes move the old name. Preserve the
            // displaced bytes and restore the name only when it is missing.
            if !path.exists() && displaced.is_file() {
                fs::rename(&displaced, path).map_err(|recovery| format!("Замена не удалась: {e}; восстановление имени тоже: {recovery}. Старая копия: {}", displaced.display()))?;
            }
            return Err(format!("Не заменить {}: {e}. Закройте Antigravity, CLI и обновлятор; файлы/процессы принудительно не изменяются. Резервные копии сохранены.", path.display()));
        }
        let displaced_data = read_target(&displaced).map_err(|e| format!("Не удалось проверить перемещённый оригинал: {e}. Он сохранён в {}. Автоматическая замена этого файла старой копией запрещена.", displaced.display()))?;
        if displaced_data != before {
            // An updater replaced the file between the last check and the OS
            // operation. Put its version back only if our output is still there.
            ensure_unchanged(path, after)?;
            let undo = stage(path, &displaced_data)?;
            let unexpected_output = unique_sibling(path, "interrupted");
            replace_file(path, &undo.0, &unexpected_output).map_err(|e| {
                format!(
                    "Конфликт обновления; сохранена копия {}. Ошибка восстановления: {e}",
                    displaced.display()
                )
            })?;
            // A second updater write can race with the recovery replacement as
            // well. Keep both copies on any uncertainty; never delete bytes
            // merely because a temporary name was assigned by this process.
            let recovery_check = read_target(&unexpected_output).and_then(|data| {
                if data == after {
                    ensure_unchanged(path, &displaced_data)
                } else {
                    Err("Повторное изменение файла во время восстановления".into())
                }
            });
            if let Err(e) = recovery_check {
                return Err(format!(
                    "{e}. Сохранены обе копии: {} и {}. Проверьте их до повторного запуска.",
                    displaced.display(),
                    unexpected_output.display()
                ));
            }
            let _ = fs::remove_file(&unexpected_output);
            let _ = fs::remove_file(&displaced);
            return Err("Обнаружено одновременное обновление; версия обновлятора восстановлена. Повторите после закрытия клиента.".into());
        }
        *rollback_current = true;
        ensure_unchanged(path, after)?;
        fs::remove_file(&displaced).map_err(|e| {
            format!(
                "Файл изменён, но не удалена временная копия {}: {e}",
                displaced.display()
            )
        })?;
    }
    #[cfg(not(windows))]
    {
        // POSIX implementation is used for fixture tests only. The released
        // application refuses to mutate real installations on non-Windows hosts.
        fs::rename(&temp.0, path).map_err(|e| format!("Не заменить {}: {e}", path.display()))?;
        ensure_unchanged(path, after)?;
    }
    Ok(())
}

fn write_probe(path: &Path) -> Result<(), String> {
    if fs::metadata(path)
        .map_err(|e| e.to_string())?
        .permissions()
        .readonly()
    {
        return Err(format!("Файл защищён от записи: {}", path.display()));
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1); // FILE_SHARE_READ: no writes/deletes during this probe.
    }
    options.open(path).map_err(|e| format!("Нет доступа для замены {}: {e}. Закройте Antigravity/CLI. Для Program Files могут потребоваться права администратора.", path.display()))?;
    Ok(())
}

/// Preflight every target, backup and stage every write, then commit. A normal
/// I/O failure triggers a guarded rollback of already committed files. A power
/// loss cannot be made multi-file atomic; the durable per-version records let
/// the next status/apply/restore inspect the actual state and recover safely.
pub fn execute(plans: &[Prepared]) -> Result<(), String> {
    let mut ordered: Vec<&Prepared> = plans.iter().collect();
    ordered.sort_by(|a, b| a.path.cmp(&b.path));
    let mut locks = Vec::new();
    for plan in &ordered {
        let lock_path = suffixed(&plan.path, ".ag-local.lock");
        reject_links(&lock_path)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| format!("Не открыть блокировку {}: {e}", lock_path.display()))?;
        lock.try_lock()
            .map_err(|e| format!("Другой экземпляр меняет {}: {e}", plan.path.display()))?;
        locks.push(lock); // OS releases the locks even if the process crashes.
    }
    for plan in &ordered {
        ensure_unchanged(&plan.path, &plan.before)?;
        write_probe(&plan.path)?;
    }
    let mut staged = Vec::new();
    for plan in &ordered {
        save_backup(plan)?;
        staged.push(stage(&plan.path, &plan.after)?);
    }
    // Nothing is written to a target until all required backups and temporary
    // files exist and have been read back successfully.
    for plan in &ordered {
        ensure_unchanged(&plan.path, &plan.before)?;
    }
    for (index, (plan, temp)) in ordered.iter().zip(staged.iter()).enumerate() {
        let mut rollback_current = true;
        if let Err(error) = commit_file(
            &plan.path,
            temp,
            &plan.before,
            &plan.after,
            &mut rollback_current,
        ) {
            let mut recovery_errors = Vec::new();
            // Include the current file: a post-write verification can fail.
            for (previous_index, previous) in ordered[..=index].iter().enumerate().rev() {
                if previous_index == index && !rollback_current {
                    recovery_errors.push(format!("{}: возможен конфликт с обновлятором; файл и перемещённая копия оставлены для проверки, старые байты не навязаны", previous.path.display()));
                    continue;
                }
                match read_target(&previous.path) {
                    Ok(data) if data == previous.before => {}
                    Ok(data) if data == previous.after => {
                        let result = stage(&previous.path, &previous.before).and_then(|undo| {
                            commit_file(
                                &previous.path,
                                &undo,
                                &previous.after,
                                &previous.before,
                                &mut true,
                            )
                        });
                        if let Err(e) = result {
                            recovery_errors.push(e);
                        }
                    }
                    Ok(_) => recovery_errors.push(format!(
                        "{} изменён извне; автоматический откат пропущен",
                        previous.path.display()
                    )),
                    Err(e) => recovery_errors.push(e),
                }
            }
            if recovery_errors.is_empty() {
                return Err(format!(
                    "{error}\nИзменённые этой операцией файлы возвращены к состоянию до запуска."
                ));
            }
            return Err(format!(
                "{error}\nНе все файлы удалось вернуть. Проверенные резервные копии сохранены:\n{}",
                recovery_errors.join("\n")
            ));
        }
    }
    drop(locks);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = unique_sibling(&std::env::temp_dir().join("ag-local-fixture"), "dir");
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn native(&self, name: &str, extra: &[u8]) -> Target {
            let mut data = vec![0u8; 1024];
            data[..2].copy_from_slice(b"MZ");
            data[0x3c..0x40].copy_from_slice(&128u32.to_le_bytes());
            data[128..132].copy_from_slice(b"PE\0\0");
            data[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
            data[134..136].copy_from_slice(&1u16.to_le_bytes());
            data[148..150].copy_from_slice(&240u16.to_le_bytes());
            data[150..152].copy_from_slice(&0x22u16.to_le_bytes());
            data[152..154].copy_from_slice(&0x20bu16.to_le_bytes());
            data[208..212].copy_from_slice(&0x2000u32.to_le_bytes());
            data[212..216].copy_from_slice(&512u32.to_le_bytes());
            data[392 + 8..392 + 12].copy_from_slice(&512u32.to_le_bytes());
            data[392 + 12..392 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
            data[392 + 16..392 + 20].copy_from_slice(&512u32.to_le_bytes());
            data[392 + 20..392 + 24].copy_from_slice(&512u32.to_le_bytes());
            data[512..522].copy_from_slice(b"ineligible");
            data[550..561].copy_from_slice(b"https_proxy");
            data[600..600 + extra.len()].copy_from_slice(extra);
            let path = self.0.join(name);
            fs::write(&path, data).unwrap();
            Target {
                path,
                kind: PatchKind::Native,
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn apply_is_idempotent_and_restore_is_byte_exact() {
        let fixture = Fixture::new();
        let target = fixture.native("agy.exe", b"version-one");
        let original = fs::read(&target.path).unwrap();
        let plan = prepare(&target, Mode::Apply).unwrap().unwrap();
        execute(&[plan]).unwrap();
        assert!(describe(&target).unwrap().contains("копия проверена"));
        assert!(prepare(&target, Mode::Apply).unwrap().is_none());
        let plan = prepare(&target, Mode::Restore).unwrap().unwrap();
        execute(&[plan]).unwrap();
        assert_eq!(fs::read(&target.path).unwrap(), original);
        assert!(prepare(&target, Mode::Restore).unwrap().is_none());
    }

    #[test]
    fn tampered_backup_refuses_restore_without_touching_target() {
        let fixture = Fixture::new();
        let target = fixture.native("agy.exe", b"version-one");
        execute(&[prepare(&target, Mode::Apply).unwrap().unwrap()]).unwrap();
        let patched = fs::read(&target.path).unwrap();
        let (backup, _) = paths_for_record(&target.path, &sha256(&patched));
        fs::write(&backup, b"tampered").unwrap();
        assert!(prepare(&target, Mode::Restore).is_err());
        assert_eq!(fs::read(&target.path).unwrap(), patched);
    }

    #[test]
    fn foreign_patched_file_cannot_be_adopted_without_a_backup() {
        let fixture = Fixture::new();
        let target = fixture.native("agy.exe", b"version-one");
        let original = fs::read(&target.path).unwrap();
        fs::write(
            &target.path,
            patches::transform(target.kind, &original).unwrap(),
        )
        .unwrap();
        assert!(prepare(&target, Mode::Apply).is_err());
        assert!(prepare(&target, Mode::Restore).is_err());
    }

    #[test]
    fn update_gets_its_own_backup_and_never_downgrades() {
        let fixture = Fixture::new();
        let target = fixture.native("agy.exe", b"version-one");
        execute(&[prepare(&target, Mode::Apply).unwrap().unwrap()]).unwrap();
        let target = fixture.native("agy.exe", b"version-two");
        let update = fs::read(&target.path).unwrap();
        assert!(prepare(&target, Mode::Restore).unwrap().is_none());
        execute(&[prepare(&target, Mode::Apply).unwrap().unwrap()]).unwrap();
        execute(&[prepare(&target, Mode::Restore).unwrap().unwrap()]).unwrap();
        assert_eq!(fs::read(&target.path).unwrap(), update);
    }

    #[test]
    fn change_after_planning_aborts_all_targets() {
        let fixture = Fixture::new();
        let first = fixture.native("a.exe", b"first");
        let second = fixture.native("b.exe", b"second");
        let first_original = fs::read(&first.path).unwrap();
        let plans = vec![
            prepare(&first, Mode::Apply).unwrap().unwrap(),
            prepare(&second, Mode::Apply).unwrap().unwrap(),
        ];
        fs::write(&second.path, b"updater replaced this file").unwrap();
        assert!(execute(&plans).is_err());
        assert_eq!(fs::read(&first.path).unwrap(), first_original);
        assert_eq!(
            fs::read(&second.path).unwrap(),
            b"updater replaced this file"
        );
    }

    #[test]
    fn unavailable_backup_for_second_file_prevents_every_target_write() {
        let fixture = Fixture::new();
        let first = fixture.native("a.exe", b"first");
        let second = fixture.native("b.exe", b"second");
        let before_a = fs::read(&first.path).unwrap();
        let before_b = fs::read(&second.path).unwrap();
        let plans = vec![
            prepare(&first, Mode::Apply).unwrap().unwrap(),
            prepare(&second, Mode::Apply).unwrap().unwrap(),
        ];
        fs::write(backup_dir(&second.path), b"not a directory").unwrap();
        assert!(execute(&plans).is_err());
        assert_eq!(fs::read(&first.path).unwrap(), before_a);
        assert_eq!(fs::read(&second.path).unwrap(), before_b);
    }

    #[test]
    fn another_patcher_lock_prevents_mutation() {
        let fixture = Fixture::new();
        let target = fixture.native("agy.exe", b"first");
        let before = fs::read(&target.path).unwrap();
        let plan = prepare(&target, Mode::Apply).unwrap().unwrap();
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(suffixed(&target.path, ".ag-local.lock"))
            .unwrap();
        lock.try_lock().unwrap();
        assert!(execute(&[plan]).is_err());
        assert_eq!(fs::read(&target.path).unwrap(), before);
    }

    #[cfg(windows)]
    #[test]
    fn windows_busy_backend_prevents_all_target_writes() {
        use std::os::windows::fs::OpenOptionsExt;
        let fixture = Fixture::new();
        let first = fixture.native("a.exe", b"first");
        let second = fixture.native("b.exe", b"second");
        let before_a = fs::read(&first.path).unwrap();
        let before_b = fs::read(&second.path).unwrap();
        let plans = vec![
            prepare(&first, Mode::Apply).unwrap().unwrap(),
            prepare(&second, Mode::Apply).unwrap().unwrap(),
        ];
        let _busy = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&second.path)
            .unwrap();
        assert!(execute(&plans).is_err());
        assert_eq!(fs::read(&first.path).unwrap(), before_a);
        assert_eq!(fs::read(&second.path).unwrap(), before_b);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_target_or_backup_directory_is_rejected() {
        use std::os::unix::fs::symlink;
        let fixture = Fixture::new();
        let target = fixture.native("agy.exe", b"one");
        let link = fixture.0.join("link.exe");
        symlink(&target.path, &link).unwrap();
        assert!(prepare(
            &Target {
                path: link,
                kind: PatchKind::Native
            },
            Mode::Apply
        )
        .is_err());
        let external = fixture.0.join("elsewhere");
        fs::create_dir(&external).unwrap();
        symlink(&external, backup_dir(&target.path)).unwrap();
        let plan = prepare(&target, Mode::Apply).unwrap().unwrap();
        assert!(execute(&[plan]).is_err());
        assert_eq!(fs::read_dir(&external).unwrap().count(), 0);
    }
}
