//! Read-only discovery of supported Windows installations.
//!
//! No registry commands, recursive searches, archive extraction, downloads or
//! system changes are performed here. Discovery describes targets; `patches`
//! must still validate every file before the first write.

use crate::patches::PatchKind;
use serde_json::Value;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const NATIVE_NAMES: &[&str] = &[
    "agy.exe",
    "language_server.exe",
    "language_server_windows_x64.exe",
    "language_server_windows_arm64.exe",
];
const MAX_ASAR_HEADER: u64 = 8 * 1024 * 1024;
const MAX_JS: u64 = 64 * 1024 * 1024;
const MAX_SETTINGS: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Target {
    pub path: PathBuf,
    pub kind: PatchKind,
}

#[derive(Debug, Clone)]
pub struct Installation {
    pub root: PathBuf,
    pub label: String,
    pub targets: Vec<Target>,
    pub warnings: Vec<String>,
    /// A nonempty list makes the entire installation ineligible for apply.
    pub blockers: Vec<String>,
}

#[derive(Default)]
struct Roots {
    local: Option<PathBuf>,
    program: Option<PathBuf>,
    program_x86: Option<PathBuf>,
    profile: Option<PathBuf>,
    roaming: Option<PathBuf>,
    program_data: Option<PathBuf>,
    system: Option<PathBuf>,
}

fn absolute_env(name: &str) -> Option<PathBuf> {
    let value = std::env::var_os(name)?;
    absolute_path(PathBuf::from(value))
}

fn absolute_path(path: PathBuf) -> Option<PathBuf> {
    // An absent/empty environment variable must never turn into a path under
    // the current working directory (or a drive-relative path on Windows).
    path.is_absolute().then_some(path)
}

impl Roots {
    fn from_environment() -> Self {
        Self {
            local: absolute_env("LOCALAPPDATA"),
            program: absolute_env("PROGRAMFILES"),
            program_x86: absolute_env("PROGRAMFILES(X86)"),
            profile: absolute_env("USERPROFILE"),
            roaming: absolute_env("APPDATA"),
            program_data: absolute_env("ProgramData"),
            system: absolute_env("SystemRoot"),
        }
    }

    fn candidates(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Some(local) = &self.local {
            for name in ["Antigravity", "Antigravity IDE"] {
                out.push(local.join("Programs").join(name));
                out.push(local.join(name));
            }
            out.push(local.join("agy").join("bin"));
            out.push(local.join("agy"));
        }
        for base in [&self.program, &self.program_x86].into_iter().flatten() {
            out.push(base.join("Antigravity"));
            out.push(base.join("Antigravity IDE"));
        }
        if let Some(profile) = &self.profile {
            out.push(profile.join(".gemini").join("bin"));
        }
        out
    }

    fn downloaded_backend(&self) -> Option<PathBuf> {
        self.profile
            .as_ref()
            .map(|p| p.join(".gemini").join("bin").join("agy.exe"))
    }
}

/// Discover fixed Windows locations, or one explicitly selected installation
/// directory / known native executable. An unknown explicit layout is returned
/// with blockers, never as a successful empty installation.
pub fn discover(explicit: Option<&Path>) -> Result<Vec<Installation>, String> {
    let roots = Roots::from_environment();
    let warnings = legacy_warnings(&roots);
    if let Some(path) = explicit {
        reject_link_components(path)?;
        let path = fs::canonicalize(path)
            .map_err(|e| format!("Не удалось открыть указанный путь {}: {e}", path.display()))?;
        let mut installation = if path.is_file() {
            if !known_native_name(&path) {
                return Err("Укажите папку установки Antigravity либо agy.exe / известный language_server*.exe. Launcher, main.js и произвольные EXE не принимаются как отдельная цель.".into());
            }
            let mut inst = empty_installation(
                path.parent().unwrap_or(&path),
                "Antigravity: отдельный native backend",
            );
            add_native(&mut inst, &path);
            inst.warnings.push("Выбран только один backend. Это не проверка всей установки IDE/Desktop; для неё укажите папку приложения.".into());
            inst
        } else if path.is_dir() {
            inspect_directory(&path, &roots, true).expect("explicit directory yields a report")
        } else {
            return Err("Указанный путь не является обычным файлом или папкой.".into());
        };
        installation.warnings.extend(warnings);
        return Ok(vec![installation]);
    }

    let mut result = Vec::new();
    let mut seen = HashSet::new();
    for path in roots.candidates() {
        let metadata = match fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                let mut inst = empty_installation(&path, "Antigravity: проверка пути недоступна");
                inst.blockers
                    .push(format!("Не удалось проверить папку установки: {e}"));
                inst.warnings.extend(warnings.clone());
                result.push(inst);
                continue;
            }
        };
        if !metadata.is_dir() {
            continue;
        }
        if let Err(e) = reject_link_components(&path) {
            let mut inst = empty_installation(&path, "Antigravity: путь через ссылку");
            inst.blockers.push(e);
            inst.warnings.extend(warnings.clone());
            result.push(inst);
            continue;
        }
        let path = fs::canonicalize(&path)
            .map_err(|e| format!("Не удалось разрешить путь {}: {e}", path.display()))?;
        if !seen.insert(path.clone()) {
            continue;
        }
        if let Some(mut inst) = inspect_directory(&path, &roots, false) {
            inst.warnings.extend(warnings.clone());
            result.push(inst);
        }
    }
    Ok(result)
}

fn empty_installation(root: &Path, label: &str) -> Installation {
    Installation {
        root: root.to_path_buf(),
        label: label.into(),
        targets: Vec::new(),
        warnings: Vec::new(),
        blockers: Vec::new(),
    }
}

fn inspect_directory(root: &Path, roots: &Roots, explicit: bool) -> Option<Installation> {
    let resources = root.join("resources");
    let app = resources.join("app");
    let archive = resources.join("app.asar");
    let ide_main = app.join("out").join("main.js");
    let desktop_main = app.join("dist").join("main.js");

    // Electron can load the unpacked app in preference to the archive. Checking
    // only the archive would therefore validate a file the app never executes.
    if archive.exists() && app.exists() {
        let mut inst = empty_installation(root, "Antigravity: неоднозначная структура");
        inst.blockers.push("Одновременно существуют resources/app.asar и resources/app. Распакованная копия может перекрывать архив; требуется чистая официальная установка без старого JS-hook. Автоматическое удаление не выполняется.".into());
        return Some(inst);
    }

    if ide_main.is_file() {
        let mut inst = empty_installation(root, "Antigravity IDE");
        match checked_canonical_path(&ide_main) {
            Ok(path) => inst.targets.push(Target {
                path,
                kind: PatchKind::IdeJs,
            }),
            Err(e) => inst
                .blockers
                .push(format!("Не удалось разрешить путь main.js: {e}")),
        }
        add_bundled_backends(&mut inst);
        if app.join("extensions").join("agy").is_dir() {
            match roots.downloaded_backend() {
                Some(backend) if backend.is_file() => add_native(&mut inst, &backend),
                _ => inst.blockers.push("Обнаружено расширение agy, но его backend %USERPROFILE%\\.gemini\\bin\\agy.exe отсутствует или USERPROFILE не задан абсолютным путём. Запустите официальный IDE для установки backend, затем закройте IDE и повторите проверку.".into()),
            }
        }
        require_backend(&mut inst);
        inspect_ide_residues(&mut inst, roots, &app);
        return Some(inst);
    }

    if archive.is_file() || desktop_main.is_file() {
        let mut inst = empty_installation(root, "Antigravity Desktop");
        let shell = if archive.is_file() {
            read_asar_main(&archive)
        } else {
            read_text_bounded(&desktop_main, MAX_JS)
        };
        match shell {
            Ok(text) if old_js_marker(&text) => inst.blockers.push("Desktop содержит следы прежнего JS-hook. Установите чистую официальную версию; удаление одного маркера не восстанавливает код.".into()),
            Ok(text) if modern_desktop(&text) => {
                add_bundled_backends(&mut inst);
                require_backend(&mut inst);
                if !archive.is_file() {
                    inst.warnings.push("Используется распакованный modular Desktop. Проверена структура dist/main.js; архив не создаётся и не извлекается.".into());
                }
            }
            Ok(_) => inst.blockers.push("Неизвестный или старый Desktop: modular shell без JS auth-gates не подтверждён. Эта версия patcher не добавляет proxy-hook и не подделывает user status; обновите официальное приложение.".into()),
            Err(e) => inst.blockers.push(format!("Не удалось безопасно проверить Desktop shell: {e}")),
        }
        if resources.join("app.asar.bak").exists() {
            inst.warnings.push("Найден app.asar.bak от прежней распаковки. Он не восстанавливается автоматически: версия резервной копии может отличаться.".into());
        }
        return Some(inst);
    }

    let has_launcher = [
        "Antigravity.exe",
        "Antigravity IDE.exe",
        "Antigravity CLI.exe",
    ]
    .iter()
    .any(|name| root.join(name).is_file());
    // A damaged/new GUI layout with a CLI beside it is not a validated GUI
    // installation. A user may select that native file explicitly if intended.
    if has_launcher || resources.exists() {
        let mut inst = empty_installation(root, "Antigravity: неподдерживаемая структура");
        inst.blockers.push("Найдены признаки приложения, но его IDE/Desktop структура не распознана. Наличие agy.exe рядом не подтверждает поддержку всего приложения.".into());
        return Some(inst);
    }

    let has_native = NATIVE_NAMES.iter().any(|name| root.join(name).is_file());
    if has_native {
        let mut inst = empty_installation(root, "Antigravity CLI / native backend");
        for name in NATIVE_NAMES {
            let path = root.join(name);
            if path.is_file() {
                add_native(&mut inst, &path);
            }
        }
        require_backend(&mut inst);
        return Some(inst);
    }

    if explicit {
        let mut inst = empty_installation(root, "Antigravity: неподдерживаемая структура");
        inst.blockers.push("Не найдены известные IDE/Desktop файлы или native backend. Укажите корень установки; неизвестная структура не считается успешно пропатченной.".into());
        return Some(inst);
    }
    None
}

fn known_native_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            NATIVE_NAMES
                .iter()
                .any(|expected| name.eq_ignore_ascii_case(expected))
        })
}

fn add_bundled_backends(inst: &mut Installation) {
    let directories = [
        inst.root.clone(),
        inst.root.join("resources").join("bin"),
        inst.root
            .join("resources")
            .join("app")
            .join("extensions")
            .join("antigravity")
            .join("bin"),
    ];
    for dir in directories {
        for name in NATIVE_NAMES {
            let path = dir.join(name);
            if path.is_file() {
                add_native(inst, &path);
            }
        }
    }
}

fn add_native(inst: &mut Installation, path: &Path) {
    let checked = checked_canonical_path(path).and_then(|path| {
        check_pe(&path)?;
        Ok(path)
    });
    match checked {
        Ok(path) => {
            if !inst.targets.iter().any(|target| target.path == path) {
                inst.targets.push(Target {
                    path,
                    kind: PatchKind::Native,
                });
            }
        }
        Err(e) => inst.blockers.push(format!("{}: {e}", path.display())),
    }
}

fn require_backend(inst: &mut Installation) {
    if !inst
        .targets
        .iter()
        .any(|target| target.kind == PatchKind::Native)
    {
        inst.blockers.push("Не найден проверяемый Windows native backend. Один JS-файл не означает готовую работающую установку.".into());
    }
}

fn checked_canonical_path(path: &Path) -> Result<PathBuf, String> {
    reject_link_components(path)?;
    fs::canonicalize(path).map_err(|e| format!("Не удалось разрешить путь {}: {e}", path.display()))
}

/// Keep the originally observed path until all ancestors have been checked.
/// Canonicalizing first would hide a symlink/junction from storage's guard.
fn reject_link_components(path: &Path) -> Result<(), String> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(path)
    };
    let mut ancestors: Vec<_> = absolute.ancestors().collect();
    ancestors.reverse();
    for part in ancestors {
        match fs::symlink_metadata(part) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(format!("Путь проходит через символическую ссылку: {}. Укажите реальный путь установки.", part.display()));
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if metadata.file_attributes() & 0x400 != 0 {
                        return Err(format!("Путь проходит через reparse point: {}. Укажите реальный путь установки.", part.display()));
                    }
                }
            }
            // An absent candidate is handled by discovery; no existing child
            // below an absent parent can be followed during this inspection.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => {
                return Err(format!(
                    "Не удалось проверить компоненты пути {}: {e}",
                    part.display()
                ))
            }
        }
    }
    Ok(())
}

/// This is only a bounded format check. The patch module validates signatures.
fn check_pe(path: &Path) -> Result<(), String> {
    let mut file = File::open(path).map_err(|e| format!("Не удалось прочитать EXE: {e}"))?;
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    if !metadata.is_file() {
        return Err("Native backend не является обычным файлом".into());
    }
    let len = metadata.len();
    let mut dos = [0; 64];
    file.read_exact(&mut dos)
        .map_err(|_| "EXE слишком короткий для DOS header".to_string())?;
    if &dos[..2] != b"MZ" {
        return Err("Это не Windows PE executable (нет MZ header)".into());
    }
    let offset = u32::from_le_bytes(dos[60..64].try_into().unwrap()) as u64;
    if !(64..=16 * 1024 * 1024).contains(&offset)
        || offset.checked_add(4).is_none_or(|end| end > len)
    {
        return Err("Некорректное расположение PE header".into());
    }
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| e.to_string())?;
    let mut signature = [0; 4];
    file.read_exact(&mut signature).map_err(|e| e.to_string())?;
    if signature != *b"PE\0\0" {
        return Err("Это не Windows PE executable (нет PE signature)".into());
    }
    Ok(())
}

fn modern_desktop(text: &str) -> bool {
    text.contains("./languageServer")
        && text.contains("./ipcHandlers")
        && ![
            "_handleAuthErrorResponse",
            "getUserStatus",
            "\"AUTH_SUCCESS\"",
            "\"SET_INELIGIBLE\"",
        ]
        .iter()
        .any(|gate| text.contains(gate))
}

fn old_js_marker(text: &str) -> bool {
    [
        "AG_PROXY_HOOK",
        "/*[AG_PATCHED]*/",
        "/*[AG_EXT_PATCHED]*/",
        "// UNLOCKED",
        "AG_LS_PROXY",
    ]
    .iter()
    .any(|marker| text.contains(marker))
}

fn read_text_bounded(path: &Path, limit: u64) -> Result<String, String> {
    reject_link_components(path)?;
    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err(format!(
            "{} имеет неподдерживаемый тип или размер",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err("Файл вырос во время проверки и превышает лимит".into());
    }
    String::from_utf8(bytes).map_err(|_| "Текст не является UTF-8".into())
}

fn read_asar_main(path: &Path) -> Result<String, String> {
    reject_link_components(path)?;
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    if !metadata.is_file() {
        return Err("ASAR не является обычным файлом".into());
    }
    let len = metadata.len();
    let bytes = read_asar_entry(&mut file, len, "dist/main.js")?;
    String::from_utf8(bytes).map_err(|_| "ASAR main.js не является UTF-8".into())
}

/// Reads one packed entry. All lengths and offsets are checked before allocating
/// or seeking; links and unpacked entries are not followed.
fn read_asar_entry<R: Read + Seek>(
    reader: &mut R,
    len: u64,
    name: &str,
) -> Result<Vec<u8>, String> {
    let invalid = || "Некорректный или неподдерживаемый ASAR header".to_string();
    let mut prefix = [0; 16];
    reader.read_exact(&mut prefix).map_err(|_| invalid())?;
    let number = |at| u32::from_le_bytes(prefix[at..at + 4].try_into().unwrap()) as u64;
    let header_size = number(4);
    let json_size = number(12);
    if number(0) != 4
        || !(8..=MAX_ASAR_HEADER).contains(&header_size)
        || header_size % 4 != 0
        || number(8) != header_size - 4
        || json_size > header_size - 8
        || header_size - 8 - json_size > 3
    {
        return Err(invalid());
    }
    let base = header_size.checked_add(8).ok_or_else(invalid)?;
    if base > len {
        return Err("ASAR header выходит за границы файла".into());
    }
    let mut json = vec![0; json_size as usize];
    reader.read_exact(&mut json).map_err(|_| invalid())?;
    let tree: Value = serde_json::from_slice(&json).map_err(|_| invalid())?;
    let mut node = &tree;
    for part in name.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err("Недопустимый ASAR entry path".into());
        }
        if node.get("link").is_some()
            || node
                .get("unpacked")
                .is_some_and(|value| value != &Value::Bool(false))
        {
            return Err("ASAR entry path проходит через ссылку или unpacked-каталог".into());
        }
        node = node
            .get("files")
            .and_then(|files| files.get(part))
            .ok_or_else(|| format!("ASAR не содержит {name}"))?;
    }
    if node.get("files").is_some()
        || node.get("link").is_some()
        || node
            .get("unpacked")
            .is_some_and(|value| value != &Value::Bool(false))
    {
        return Err("ASAR entry является каталогом, ссылкой или внешним unpacked-файлом".into());
    }
    let size = node
        .get("size")
        .and_then(Value::as_u64)
        .ok_or_else(invalid)?;
    if size == 0 || size > MAX_JS {
        return Err("Размер ASAR main.js вне допустимых границ".into());
    }
    let offset = node
        .get("offset")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    if offset.is_empty() || !offset.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    let offset: u64 = offset.parse().map_err(|_| invalid())?;
    let start = base.checked_add(offset).ok_or_else(invalid)?;
    let end = start.checked_add(size).ok_or_else(invalid)?;
    if end > len {
        return Err("ASAR entry выходит за границы файла".into());
    }
    reader
        .seek(SeekFrom::Start(start))
        .map_err(|e| e.to_string())?;
    let mut data = vec![0; size as usize];
    reader.read_exact(&mut data).map_err(|e| e.to_string())?;
    Ok(data)
}

fn legacy_warnings(roots: &Roots) -> Vec<String> {
    let mut warnings = Vec::new();
    for (name, message) in [
        ("AG_LS_PROXY", "В окружении присутствует AG_LS_PROXY старого unlocker: VPN-only routing не подтверждён. Удаление не выполняется; проверьте старую службу и перезапустите приложение из чистого окружения."),
        ("CLOUD_CODE_URL", "В окружении присутствует CLOUD_CODE_URL: выбран нестандартный API endpoint, VPN-only routing не подтверждён. Значение не отображается и не меняется; проверьте, нужен ли этот override."),
    ] {
        if std::env::var_os(name).is_some_and(|value| !value.is_empty()) {
            warnings.push(message.into());
        }
    }
    for name in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
        if std::env::var(name).is_ok_and(|value| known_loopback_proxy(&value)) {
            warnings.push(format!("{name} указывает на loopback с портом прежнего unlocker. Это может быть и ваш собственный proxy/VPN: значение не меняется, проверьте владельца listener."));
        }
    }
    if let Some(base) = &roots.program_data {
        if base.join("AGUnlocker").join("ag_dns.exe").exists() {
            warnings.push("Найден %ProgramData%\\AGUnlocker\\ag_dns.exe. Он может запускаться задачами AG Unlocker DNS / AG Unlocker Watchdog и менять маршрутизацию. Файл не доказывает, что задачи активны; проверьте и отключите старый unlocker перед VPN-only использованием.".into());
        }
    }
    if let Some(base) = &roots.local {
        let old = base.join("AGUnlocker");
        if ["proxy_port", "ca.pem", "ca.key"]
            .iter()
            .any(|name| old.join(name).exists())
        {
            warnings.push("Найдены локальные следы proxy/CA прежнего AGUnlocker. Они не читаются и не удаляются; проверьте старую службу, настройки proxy и доверенные сертификаты.".into());
        }
    }
    if let Some(base) = &roots.system {
        let hosts = base
            .join("System32")
            .join("drivers")
            .join("etc")
            .join("hosts");
        match read_text_bounded(&hosts, MAX_SETTINGS) {
            Ok(text) if text.contains("AG_UNLOCKER_HOSTS_BEGIN") || text.contains("AG_UNLOCKER_HOSTS_END") =>
                warnings.push("В hosts найден блок AG_UNLOCKER_HOSTS: он может направлять Google на старый proxy или loopback. Patcher не меняет hosts; удаляйте только подтверждённый блок прежнего unlocker с сохранением остальных записей.".into()),
            Err(_) if hosts.exists() => warnings.push("Не удалось проверить hosts на следы прежнего unlocker. Проверка установки не подтверждает чистоту системной маршрутизации.".into()),
            _ => {}
        }
    }
    warnings
}

fn known_loopback_proxy(value: &str) -> bool {
    let value = value.trim().trim_end_matches('/');
    let authority = value
        .strip_prefix("http://")
        .or_else(|| value.strip_prefix("https://"))
        .unwrap_or(value);
    [53129, 43129, 44129, 45129, 46129, 47129, 48129]
        .iter()
        .any(|port| {
            authority.eq_ignore_ascii_case(&format!("127.0.0.1:{port}"))
                || authority.eq_ignore_ascii_case(&format!("localhost:{port}"))
                || authority.eq_ignore_ascii_case(&format!("[::1]:{port}"))
        })
}

fn inspect_ide_residues(inst: &mut Installation, roots: &Roots, app: &Path) {
    for path in [
        app.join("out").join("main.js.ag_backup"),
        app.join("extensions")
            .join("antigravity")
            .join("dist")
            .join("extension.js.ag_backup"),
    ] {
        if path.exists() {
            inst.warnings.push("Найден .ag_backup прежнего JS-patcher. Он не используется для автоматического восстановления: версия и исходная чистота не подтверждены.".into());
            break;
        }
    }
    let extension = app
        .join("extensions")
        .join("antigravity")
        .join("dist")
        .join("extension.js");
    if extension.exists() {
        match read_text_bounded(&extension, MAX_JS) {
            Ok(text) if old_js_marker(&text) => inst.blockers.push("extension.js содержит старый патч статуса пользователя. Для минимального local patch нужна чистая официальная копия; автоматическое снятие маркера небезопасно.".into()),
            Err(e) => inst.blockers.push(format!("Не удалось проверить extension.js на старые hooks: {e}")),
            _ => {}
        }
    }
    let Some(roaming) = &roots.roaming else {
        return;
    };
    let mut names = vec!["Antigravity".to_string(), "Antigravity IDE".to_string()];
    if let Ok(text) = read_text_bounded(&app.join("product.json"), MAX_SETTINGS) {
        if let Ok(product) = serde_json::from_str::<Value>(&text) {
            if let Some(name) = product.get("nameShort").and_then(Value::as_str) {
                if !name.is_empty()
                    && name.len() <= 100
                    && !name.contains(['/', '\\', ':'])
                    && name != "."
                    && name != ".."
                {
                    names.push(name.into());
                }
            }
        }
    }
    names.sort();
    names.dedup();
    for name in names {
        let settings = roaming.join(name).join("User").join("settings.json");
        if let Ok(text) = read_text_bounded(&settings, MAX_SETTINGS) {
            // JSONC is deliberately not rewritten or parsed as ordinary JSON.
            // A mention in a comment is also reported as a possible override.
            if text.contains("\"jetski.cloudCodeUrl\"") || text.contains("\"http.proxy\"") {
                inst.warnings.push(format!("В {} есть упоминание endpoint/proxy setting (возможно, в комментарии). Проверьте его совместимость с вашим VPN; значение не отображается и не меняется.", settings.display()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "ag-discovery-{}-{nonce}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn write(&self, relative: &str, bytes: &[u8]) -> PathBuf {
            let path = self.0.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, bytes).unwrap();
            path
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn minimal_pe() -> Vec<u8> {
        let mut bytes = vec![0; 68];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60..64].copy_from_slice(&64u32.to_le_bytes());
        bytes[64..].copy_from_slice(b"PE\0\0");
        bytes
    }

    fn asar(node: Value, payload: &[u8]) -> Vec<u8> {
        let json =
            serde_json::to_vec(&serde_json::json!({"files":{"dist":{"files":{"main.js":node}}}}))
                .unwrap();
        let header_size = (8 + json.len() + 3) & !3;
        let mut out = Vec::new();
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&(header_size as u32).to_le_bytes());
        out.extend_from_slice(&((header_size - 4) as u32).to_le_bytes());
        out.extend_from_slice(&(json.len() as u32).to_le_bytes());
        out.extend_from_slice(&json);
        out.resize(8 + header_size, 0);
        out.extend_from_slice(payload);
        out
    }

    fn read_fixture(bytes: Vec<u8>) -> Result<Vec<u8>, String> {
        let len = bytes.len() as u64;
        read_asar_entry(&mut Cursor::new(bytes), len, "dist/main.js")
    }

    #[test]
    fn unset_and_relative_roots_never_search_the_working_directory() {
        assert!(Roots::default().candidates().is_empty());
        assert!(absolute_path(PathBuf::new()).is_none());
        assert!(absolute_path(PathBuf::from("Programs")).is_none());
    }

    #[test]
    fn ide_without_backend_is_blocked_even_when_main_js_exists() {
        let dir = Scratch::new();
        dir.write(
            "resources/app/out/main.js",
            b"a real main.js is validated later",
        );
        let inst = inspect_directory(&dir.0, &Roots::default(), true).unwrap();
        assert_eq!(inst.targets.len(), 1);
        assert_eq!(inst.targets[0].kind, PatchKind::IdeJs);
        assert!(!inst.blockers.is_empty());
    }

    #[test]
    fn agy_extension_requires_the_downloaded_backend_and_keeps_both_targets() {
        let dir = Scratch::new();
        dir.write("resources/app/out/main.js", b"main");
        fs::create_dir_all(dir.0.join("resources/app/extensions/agy")).unwrap();
        let roots = Roots {
            profile: Some(dir.0.join("profile")),
            ..Roots::default()
        };
        assert!(!inspect_directory(&dir.0, &roots, true)
            .unwrap()
            .blockers
            .is_empty());
        dir.write("profile/.gemini/bin/agy.exe", &minimal_pe());
        let inst = inspect_directory(&dir.0, &roots, true).unwrap();
        assert!(inst.blockers.is_empty(), "{:?}", inst.blockers);
        assert_eq!(inst.targets.len(), 2);
    }

    #[test]
    fn packed_modular_desktop_is_read_without_extracting_an_app_directory() {
        let dir = Scratch::new();
        let shell = b"require('./languageServer');require('./ipcHandlers');";
        dir.write(
            "resources/app.asar",
            &asar(serde_json::json!({"size":shell.len(),"offset":"0"}), shell),
        );
        dir.write("resources/bin/language_server.exe", &minimal_pe());
        let inst = inspect_directory(&dir.0, &Roots::default(), true).unwrap();
        assert!(inst.blockers.is_empty(), "{:?}", inst.blockers);
        assert_eq!(inst.targets.len(), 1);
        assert_eq!(inst.targets[0].kind, PatchKind::Native);
        assert!(!dir.0.join("resources/app").exists());
    }

    #[test]
    fn legacy_desktop_and_shadowing_app_directory_do_not_succeed() {
        let dir = Scratch::new();
        dir.write("resources/app/dist/main.js", b"getUserStatus();");
        dir.write("resources/bin/language_server.exe", &minimal_pe());
        let inst = inspect_directory(&dir.0, &Roots::default(), true).unwrap();
        assert!(!inst.blockers.is_empty());
        assert!(inst.targets.is_empty());
        dir.write("resources/app.asar", b"not read when shadowed");
        let inst = inspect_directory(&dir.0, &Roots::default(), true).unwrap();
        assert!(!inst.blockers.is_empty());
        assert!(inst.targets.is_empty());
    }

    #[test]
    fn malformed_asar_sizes_offsets_and_external_entries_are_rejected() {
        let huge_offset = serde_json::json!({"size":1,"offset":u64::MAX.to_string()});
        assert!(read_fixture(asar(huge_offset, b"x")).is_err());
        assert!(read_fixture(asar(serde_json::json!({"size":2,"offset":"0"}), b"x")).is_err());
        assert!(read_fixture(asar(
            serde_json::json!({"size":MAX_JS+1,"offset":"0"}),
            b"x"
        ))
        .is_err());
        assert!(read_fixture(asar(
            serde_json::json!({"size":1,"offset":"0","unpacked":true}),
            b"x"
        ))
        .is_err());
        assert!(read_fixture(asar(
            serde_json::json!({"size":1,"offset":"0","link":"../../elsewhere"}),
            b"x"
        ))
        .is_err());
        let mut bytes = asar(serde_json::json!({"size":1,"offset":"0"}), b"x");
        bytes[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(read_fixture(bytes).is_err());
    }

    #[test]
    fn a_named_file_without_a_pe_header_is_not_a_valid_backend() {
        let dir = Scratch::new();
        dir.write("agy.exe", b"not a PE executable");
        let inst = inspect_directory(&dir.0, &Roots::default(), true).unwrap();
        assert!(!inst.blockers.is_empty());
        assert!(inst.targets.is_empty());
    }

    #[test]
    fn unknown_gui_with_a_cli_beside_it_is_not_reported_as_supported_gui() {
        let dir = Scratch::new();
        dir.write("Antigravity.exe", &minimal_pe());
        dir.write("agy.exe", &minimal_pe());
        let inst = inspect_directory(&dir.0, &Roots::default(), true).unwrap();
        assert!(!inst.blockers.is_empty());
        assert!(inst.targets.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_files_and_installation_ancestors_are_rejected_before_canonicalizing() {
        use std::os::unix::fs::symlink;
        let dir = Scratch::new();
        let target = dir.write("real/agy.exe", &minimal_pe());
        let file_link = dir.0.join("agy.exe");
        symlink(&target, &file_link).unwrap();
        assert!(discover(Some(&file_link)).is_err());
        let dir_link = dir.0.join("aliased");
        symlink(dir.0.join("real"), &dir_link).unwrap();
        assert!(discover(Some(&dir_link)).is_err());
        assert!(checked_canonical_path(&dir_link.join("agy.exe")).is_err());
    }

    #[test]
    fn no_proxy_or_auth_hook_is_classified_as_a_clean_modular_shell() {
        let modular = "require('./languageServer');require('./ipcHandlers');";
        assert!(modern_desktop(modular));
        assert!(!modern_desktop(&format!("{modular} getUserStatus()")));
        assert!(old_js_marker(&format!("{modular} /*[AG_PROXY_HOOK]*/")));
        assert!(known_loopback_proxy("http://127.0.0.1:53129/"));
        assert!(!known_loopback_proxy("http://127.0.0.1:1080"));
        assert!(!known_loopback_proxy(
            "http://127.0.0.1:53129.attacker.example"
        ));
    }
}
