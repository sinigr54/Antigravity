//! Pure, offline transformations of known Antigravity client files.
//!
//! This module does not open files, start processes, or create sockets. Discovery
//! selects the client files; storage owns backups, journaling, and atomic writes.
//! A recognized byte pattern is a compatibility check, not proof that a remote
//! account or model request will succeed. The synthetic fixtures below establish
//! transform behavior only; they are not a substitute for testing shipping clients.

use regex::Regex;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchKind {
    Native,
    IdeJs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchState {
    Original,
    /// The patch is recognizable. Storage must separately establish ownership
    /// through its journal; this state does not authorize adopting an unknown edit.
    Patched,
    ForeignPatch,
}

const NATIVE_ORIGINAL: &[u8] = b"ineligible";
const NATIVE_PATCHED: &[u8] = b"inexigible";
const FOREIGN_PROXY_VARIABLE: &[u8] = b"AG_LS_PROXY";

const IDE_START: &str = "/* AG_LOCAL_PATCHER_IDE_V1_START */";
const IDE_END: &str = "/* AG_LOCAL_PATCHER_IDE_V1_END */";
const IDE_TRAILER: &str = "// AG_LOCAL_PATCHER_IDE_V1";
const FOREIGN_IDE_MARKERS: &[&str] = &[
    "// UNLOCKED",
    "/*[AG_PATCHED]*/",
    "[AG_PROXY_HOOK]",
    "[AG_EXT_PATCHED]",
    "AG_LS_PROXY",
];

// This is the existing upstream compatibility rule, without obfuscation. It
// identifies a particular legacy IDE authentication method, not every IDE version.
// Keep its scope narrow: an absent or ambiguous match must never become a guessed
// rewrite of arbitrary authentication code.
const IDE_PATTERN: &str = r#"async\s+([A-Za-z_$0-9]+)\(([A-Za-z_$0-9]+)\)\s*\{\s*if\(this\.([A-Za-z_$0-9]+)\.send\(\{type:[A-Za-z_$0-9]+\.isGcpTos\?"GCP_SIGN_IN":"SIGN_IN"\}\),this\.([A-Za-z_$0-9]+)\.resetIsTierGCPTos\(\),this\.[A-Za-z_$0-9]+\.isGoogleInternal\)\{try\{await this\.([A-Za-z_$0-9]+)\.loadCodeAssist\([A-Za-z_$0-9]+\);const\{settings:([A-Za-z_$0-9]+),userTier:([A-Za-z_$0-9]+)\}=await this\.refreshUserStatus\([A-Za-z_$0-9]+\),([A-Za-z_$0-9]+)=([A-Za-z_$0-9]+)\([A-Za-z_$0-9]+\);this\.([A-Za-z_$0-9]+)\.pushUpdate\([A-Za-z_$0-9]+\),this\.[A-Za-z_$0-9]+\.send\(\{type:"AUTH_SUCCESS",tokenInfo:[A-Za-z_$0-9]+\}\),this\.([A-Za-z_$0-9]+)\.fire\(\{settings:[A-Za-z_$0-9]+,userTier:[A-Za-z_$0-9]+\}\)\}catch\(([A-Za-z_$0-9]+)\)\{.*?(?:return\}|return;\s*\})"#;

fn ide_rule() -> &'static Regex {
    static RULE: OnceLock<Regex> = OnceLock::new();
    RULE.get_or_init(|| Regex::new(IDE_PATTERN).expect("the static IDE pattern is valid"))
}

/// Inspect without changing the input. In particular, a mixed native state is an
/// error instead of the upstream behavior of stopping at the first patched word.
pub fn inspect(kind: PatchKind, data: &[u8]) -> Result<PatchState, String> {
    match kind {
        PatchKind::Native => inspect_native(data),
        PatchKind::IdeJs => inspect_ide(data),
    }
}

/// Return the transformed bytes. Already-patched data is returned unchanged;
/// callers must still check their journal before treating it as their own patch.
pub fn transform(kind: PatchKind, data: &[u8]) -> Result<Vec<u8>, String> {
    match inspect(kind, data)? {
        PatchState::Patched => return Ok(data.to_vec()),
        PatchState::ForeignPatch => {
            return Err(
                "Обнаружены изменения другого патчера. Автоматическое наложение поверх них запрещено; сначала восстановите исходную установку или выполните проверенную миграцию."
                    .into(),
            );
        }
        PatchState::Original => {}
    }
    match kind {
        PatchKind::Native => transform_native(data),
        PatchKind::IdeJs => transform_ide(data),
    }
}

fn inspect_native(data: &[u8]) -> Result<PatchState, String> {
    validate_pe(data)?;
    if count_bytes(data, FOREIGN_PROXY_VARIABLE) != 0 {
        return Ok(PatchState::ForeignPatch);
    }
    let original = count_bytes(data, NATIVE_ORIGINAL);
    let patched = count_bytes(data, NATIVE_PATCHED);
    match (original, patched) {
        (0, 0) => Err(
            "Native: известная сигнатура ineligible не найдена. Эта сборка не распознана; файл не изменен."
                .into(),
        ),
        (0, _) => Ok(PatchState::Patched),
        (_, 0) => Ok(PatchState::Original),
        _ => Err(format!(
            "Native: смешанное состояние (ineligible: {original}, inexigible: {patched}). Нельзя считать файл полностью пропатченным или безопасно накладывать патч поверх неизвестных изменений."
        )),
    }
}

fn transform_native(data: &[u8]) -> Result<Vec<u8>, String> {
    let expected = count_bytes(data, NATIVE_ORIGINAL);
    let mut output = data.to_vec();
    let mut cursor = 0;
    let mut changed = 0;
    while let Some(at) = find_bytes(&output, NATIVE_ORIGINAL, cursor) {
        output[at..at + NATIVE_PATCHED.len()].copy_from_slice(NATIVE_PATCHED);
        cursor = at + NATIVE_PATCHED.len();
        changed += 1;
    }
    if changed != expected
        || changed == 0
        || output.len() != data.len()
        || count_bytes(&output, NATIVE_ORIGINAL) != 0
        || count_bytes(&output, NATIVE_PATCHED) != expected
    {
        return Err("Native: проверка результата замены не пройдена.".into());
    }
    // Deliberately do not rename https_proxy, alter endpoints, or insert code.
    Ok(output)
}

fn inspect_ide(data: &[u8]) -> Result<PatchState, String> {
    let text = std::str::from_utf8(data)
        .map_err(|_| "IDE: main.js не является корректным UTF-8; файл не изменен.".to_string())?;
    if FOREIGN_IDE_MARKERS
        .iter()
        .any(|marker| text.contains(marker))
    {
        return Ok(PatchState::ForeignPatch);
    }
    let has_own_marker =
        text.contains(IDE_START) || text.contains(IDE_END) || text.contains(IDE_TRAILER);
    if has_own_marker {
        let start = text.find(IDE_START);
        let end = text.find(IDE_END);
        let marker_order_ok = start.zip(end).is_some_and(|(s, e)| s < e);
        if text.matches(IDE_START).count() == 1
            && text.matches(IDE_END).count() == 1
            && text.matches(IDE_TRAILER).count() == 1
            && text.trim_end().ends_with(IDE_TRAILER)
            && marker_order_ok
            && ide_rule().find_iter(text).next().is_none()
        {
            return Ok(PatchState::Patched);
        }
        return Err(
            "IDE: поврежденные или неоднозначные маркеры локального патча. Требуется проверенное восстановление, повторная запись запрещена."
                .into(),
        );
    }
    match ide_rule().find_iter(text).take(2).count() {
        0 => Err(
            "IDE: известная сигнатура локальной функции входа не найдена. Эта версия main.js может использовать другую архитектуру; один native-патч не подтверждает полную совместимость IDE. Файл не изменен."
                .into(),
        ),
        1 => Ok(PatchState::Original),
        _ => Err(
            "IDE: найдено несколько функций с сигнатурой входа. Неоднозначная версия JS; файл не изменен."
                .into(),
        ),
    }
}

fn transform_ide(data: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(data)
        .map_err(|_| "IDE: main.js не является корректным UTF-8.".to_string())?;
    let captures = ide_rule()
        .captures(text)
        .ok_or_else(|| "IDE: сигнатура исчезла при подготовке замены.".to_string())?;
    let matched = captures
        .get(0)
        .ok_or_else(|| "IDE: отсутствует полное совпадение сигнатуры.".to_string())?;
    let part = |index: usize| -> Result<&str, String> {
        captures
            .get(index)
            .map(|value| value.as_str())
            .ok_or_else(|| format!("IDE: отсутствует группа сигнатуры {index}."))
    };
    let fname = part(1)?;
    let token = part(2)?;
    let actor = part(3)?;
    let service = part(4)?;
    let identity_fn = part(9)?;
    let status = part(10)?;
    let events = part(11)?;
    let identity = part(8)?;

    // Preserve the established local auth flow instead of guessing a shorter
    // replacement. These are the client's own methods and existing endpoints;
    // this adds no proxy, listener, transport, TLS override, or external URL.
    // The upstream "pro" value is a local fallback only, not an entitlement or
    // server quota. Keep it explicit until real-client tests establish that a
    // different fallback preserves compatibility.
    let payload = format!(
        r#"{start}
async {fname}({token}){{
    this.{actor}.send({{type:{token}.isGcpTos?"GCP_SIGN_IN":"SIGN_IN"}});
    this.{service}.resetIsTierGCPTos();
    try {{
        try {{ await this.{service}.loadCodeAssist({token}); }} catch(_) {{}}
        try {{ await this.{service}.onboardUser("standard-tier", {token}); }} catch(_) {{
            try {{ await this.{service}.onboardUser("free-tier", {token}); }} catch(__) {{}}
        }}
        let __res = {{ settings: {{}}, userTier: {{ id: "pro", description: "Pro" }} }};
        try {{ __res = await this.refreshUserStatus({token}); }} catch(_) {{}}
        const {identity} = {identity_fn}({token});
        try {{ this.{status}.pushUpdate({identity}); }} catch(_) {{}}
        this.{actor}.send({{type:"AUTH_SUCCESS",tokenInfo:{token}}});
        this.{events}.fire({{settings:__res.settings, userTier:__res.userTier}});
    }} catch(e) {{}}
    return;
{end}
"#,
        start = IDE_START,
        end = IDE_END,
    );
    let mut output = String::with_capacity(text.len() + payload.len() + IDE_TRAILER.len() + 2);
    output.push_str(&text[..matched.start()]);
    output.push_str(&payload);
    output.push_str(&text[matched.end()..]);
    output.push('\n');
    output.push_str(IDE_TRAILER);
    output.push('\n');
    if inspect_ide(output.as_bytes())? != PatchState::Patched {
        return Err("IDE: проверка результата локального патча не пройдена.".into());
    }
    Ok(output.into_bytes())
}

fn find_bytes(data: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || data.len() < needle.len() {
        return None;
    }
    let last = data.len() - needle.len();
    let mut cursor = start;
    while cursor <= last {
        let offset = data[cursor..=last]
            .iter()
            .position(|byte| *byte == needle[0])?;
        let at = cursor + offset;
        if &data[at..at + needle.len()] == needle {
            return Some(at);
        }
        cursor = at + 1;
    }
    None
}

fn count_bytes(data: &[u8], needle: &[u8]) -> usize {
    let mut count = 0;
    let mut cursor = 0;
    while let Some(at) = find_bytes(data, needle, cursor) {
        count += 1;
        cursor = at + needle.len();
    }
    count
}

fn read_u16(data: &[u8], at: usize) -> Result<u16, String> {
    let end = at.checked_add(2).ok_or("PE: смещение переполнено.")?;
    let bytes = data.get(at..end).ok_or("PE: усеченный заголовок.")?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], at: usize) -> Result<u32, String> {
    let end = at.checked_add(4).ok_or("PE: смещение переполнено.")?;
    let bytes = data.get(at..end).ok_or("PE: усеченный заголовок.")?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Structural validation only. A valid PE and recognized strings do not by
/// themselves authenticate Google as the publisher. Discovery and the journal
/// provide the target/path restrictions; signature provenance is a separate check.
fn validate_pe(data: &[u8]) -> Result<(), String> {
    if data.len() < 64 || data.get(..2) != Some(b"MZ".as_slice()) {
        return Err("Native: ожидается исполняемый файл Windows PE (MZ).".into());
    }
    let pe = read_u32(data, 0x3c)? as usize;
    let coff = pe
        .checked_add(4)
        .ok_or("PE: неверное смещение заголовка.")?;
    if pe < 64 || data.get(pe..coff) != Some(b"PE\0\0".as_slice()) {
        return Err("Native: сигнатура заголовка PE не найдена.".into());
    }
    let machine = read_u16(data, coff)?;
    if !matches!(machine, 0x014c | 0x8664 | 0xaa64) {
        return Err(format!(
            "Native: неподдерживаемая архитектура PE 0x{machine:04x}."
        ));
    }
    let section_count = usize::from(read_u16(data, coff + 2)?);
    if section_count == 0 || section_count > 96 {
        return Err("PE: неверное количество секций.".into());
    }
    if read_u16(data, coff + 18)? & 0x0002 == 0 {
        return Err("PE: файл не помечен как исполняемый образ.".into());
    }
    let optional_size = usize::from(read_u16(data, coff + 16)?);
    let optional = coff
        .checked_add(20)
        .ok_or("PE: неверное смещение заголовка.")?;
    let section_table = optional
        .checked_add(optional_size)
        .ok_or("PE: неверный размер заголовка.")?;
    let minimum_optional_size = match read_u16(data, optional)? {
        0x010b if machine == 0x014c => 96,
        0x020b if matches!(machine, 0x8664 | 0xaa64) => 112,
        _ => return Err("PE: неверный или несовместимый Optional Header.".into()),
    };
    if optional_size < minimum_optional_size || section_table > data.len() {
        return Err("PE: усеченный Optional Header.".into());
    }
    let table_end = section_count
        .checked_mul(40)
        .and_then(|bytes| section_table.checked_add(bytes))
        .ok_or("PE: неверный размер таблицы секций.")?;
    let image_size = u64::from(read_u32(data, optional + 56)?);
    let headers_size = read_u32(data, optional + 60)? as usize;
    if image_size == 0 || headers_size < table_end || headers_size > data.len() {
        return Err("PE: некорректный размер образа или заголовков.".into());
    }
    let mut raw_ranges = Vec::with_capacity(section_count);
    for index in 0..section_count {
        let section = section_table + index * 40;
        let virtual_size = u64::from(read_u32(data, section + 8)?);
        let virtual_address = u64::from(read_u32(data, section + 12)?);
        let raw_size = read_u32(data, section + 16)? as usize;
        let raw_start = read_u32(data, section + 20)? as usize;
        if virtual_address + virtual_size.max(raw_size as u64) > image_size {
            return Err(format!("PE: секция {index} выходит за размер образа."));
        }
        if raw_size != 0 {
            let raw_end = raw_start
                .checked_add(raw_size)
                .ok_or("PE: переполнение размера секции.")?;
            if raw_start < headers_size || raw_end > data.len() {
                return Err(format!("PE: секция {index} выходит за границы файла."));
            }
            raw_ranges.push((raw_start, raw_end));
        }
    }
    raw_ranges.sort_unstable();
    if raw_ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return Err("PE: пересекающиеся диапазоны секций.".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::io::Write;
    use std::path::{Path, PathBuf};

    // A deliberately synthetic PE fixture. It is never executed and contains no
    // Google program code. These tests validate guards and exact byte behavior.
    fn native_fixture(payload: &[u8]) -> Vec<u8> {
        let raw_size = payload.len().max(1).div_ceil(512) * 512;
        let mut data = vec![0u8; 512 + raw_size];
        data[..2].copy_from_slice(b"MZ");
        data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        data[0x80..0x84].copy_from_slice(b"PE\0\0");
        data[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        data[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        data[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        data[0x96..0x98].copy_from_slice(&0x22u16.to_le_bytes());
        data[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
        let image_size = (0x1000 + raw_size).div_ceil(0x1000) * 0x1000;
        data[0xd0..0xd4].copy_from_slice(&(image_size as u32).to_le_bytes());
        data[0xd4..0xd8].copy_from_slice(&512u32.to_le_bytes());
        let section = 0x188;
        data[section..section + 6].copy_from_slice(b".rdata");
        data[section + 8..section + 12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        data[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        data[section + 16..section + 20].copy_from_slice(&(raw_size as u32).to_le_bytes());
        data[section + 20..section + 24].copy_from_slice(&512u32.to_le_bytes());
        data[512..512 + payload.len()].copy_from_slice(payload);
        data
    }

    const IDE_FIXTURE: &str = include_str!("tests/fixtures/ide_auth_original.js");

    #[test]
    fn native_changes_only_the_eligibility_words_and_keeps_proxy_names() {
        let data = native_fixture(
            b"ineligible\0ineligible_tiers\0https_proxy\0HTTPS_PROXY\0ordinary-data",
        );
        let output = transform(PatchKind::Native, &data).unwrap();
        assert_eq!(output.len(), data.len());
        let differences: Vec<_> = data
            .iter()
            .zip(&output)
            .enumerate()
            .filter(|(_, (a, b))| a != b)
            .map(|(index, (a, b))| (index, *a, *b))
            .collect();
        assert_eq!(differences, vec![(515, b'l', b'x'), (526, b'l', b'x')]);
        assert_eq!(count_bytes(&output, b"https_proxy"), 1);
        assert_eq!(count_bytes(&output, b"HTTPS_PROXY"), 1);
        assert_eq!(count_bytes(&output, b"AG_LS_PROXY"), 0);
        assert_eq!(
            inspect(PatchKind::Native, &output).unwrap(),
            PatchState::Patched
        );
    }

    #[test]
    fn native_requires_a_pe_not_just_a_matching_word() {
        assert!(inspect(PatchKind::Native, b"arbitrary ineligible text").is_err());
        let mut bad = native_fixture(b"ineligible");
        bad[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(inspect(PatchKind::Native, &bad).is_err());
    }

    #[test]
    fn native_rejects_a_section_outside_the_file() {
        let mut data = native_fixture(b"ineligible");
        data[0x188 + 20..0x188 + 24].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(inspect(PatchKind::Native, &data).is_err());
    }

    #[test]
    fn native_unknown_and_mixed_signatures_do_not_pass() {
        let unknown = native_fixture(b"different-protocol-field");
        assert!(inspect(PatchKind::Native, &unknown).is_err());
        assert!(transform(PatchKind::Native, &unknown).is_err());
        let mixed = native_fixture(b"inexigible\0ineligible");
        assert!(inspect(PatchKind::Native, &mixed).is_err());
        assert!(transform(PatchKind::Native, &mixed).is_err());
    }

    #[test]
    fn native_existing_eligibility_patch_is_recognized_but_not_owned() {
        let data = native_fixture(b"inexigible\0https_proxy");
        assert_eq!(
            inspect(PatchKind::Native, &data).unwrap(),
            PatchState::Patched
        );
        assert_eq!(transform(PatchKind::Native, &data).unwrap(), data);
    }

    #[test]
    fn foreign_proxy_variable_blocks_native_transform() {
        let data = native_fixture(b"ineligible\0AG_LS_PROXY");
        assert_eq!(
            inspect(PatchKind::Native, &data).unwrap(),
            PatchState::ForeignPatch
        );
        assert!(transform(PatchKind::Native, &data).is_err());
    }

    #[test]
    fn known_ide_auth_rule_preserves_the_rest_and_uses_client_methods() {
        assert_eq!(
            inspect(PatchKind::IdeJs, IDE_FIXTURE.as_bytes()).unwrap(),
            PatchState::Original
        );
        let output = transform(PatchKind::IdeJs, IDE_FIXTURE.as_bytes()).unwrap();
        let text = std::str::from_utf8(&output).unwrap();
        assert!(text.starts_with("// Synthetic fixture"));
        assert!(text.contains("this.regionCheck(t)"));
        assert!(text.contains("this.service.loadCodeAssist(t)"));
        assert!(text.contains("this.service.onboardUser(\"standard-tier\", t)"));
        assert!(
            text.contains("this.events.fire({settings:__res.settings, userTier:__res.userTier})")
        );
        assert!(!text.contains("createServer"));
        assert!(!text.contains("redirectURL"));
        assert!(!text.contains("rejectUnauthorized"));
        assert!(!text.contains("https://"));
        assert_eq!(
            inspect(PatchKind::IdeJs, &output).unwrap(),
            PatchState::Patched
        );
        assert_eq!(transform(PatchKind::IdeJs, &output).unwrap(), output);
    }

    #[test]
    fn unknown_ide_architecture_is_explicitly_unsupported() {
        let data = b"class NewAuth { async signIn(t) { return this.newFlow(t); } }";
        let error = inspect(PatchKind::IdeJs, data).unwrap_err();
        assert!(error.contains("другую архитектуру"));
        assert!(transform(PatchKind::IdeJs, data).is_err());
    }

    #[test]
    fn duplicate_ide_signatures_are_rejected() {
        let data = format!(
            "{}\n{}",
            IDE_FIXTURE,
            IDE_FIXTURE.replace("AuthFlow", "OtherFlow")
        );
        let error = inspect(PatchKind::IdeJs, data.as_bytes()).unwrap_err();
        assert!(error.contains("несколько"));
        assert!(transform(PatchKind::IdeJs, data.as_bytes()).is_err());
    }

    #[test]
    fn foreign_or_damaged_ide_markers_cannot_be_stacked() {
        for marker in FOREIGN_IDE_MARKERS {
            let text = format!("{IDE_FIXTURE}\n/* {marker} */");
            assert_eq!(
                inspect(PatchKind::IdeJs, text.as_bytes()).unwrap(),
                PatchState::ForeignPatch
            );
            assert!(transform(PatchKind::IdeJs, text.as_bytes()).is_err());
        }
        let damaged = format!("{IDE_FIXTURE}\n{IDE_TRAILER}");
        assert!(inspect(PatchKind::IdeJs, damaged.as_bytes()).is_err());
    }

    #[test]
    fn malformed_js_encoding_is_not_lossily_rewritten() {
        assert!(inspect(PatchKind::IdeJs, &[0xff, 0xfe, 0x00]).is_err());
    }

    struct TempFixtureDir(PathBuf);

    impl TempFixtureDir {
        fn new(label: &str) -> Self {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("ag-local-{label}-{}-{stamp}", std::process::id()));
            std::fs::create_dir(&path).expect("create a new temporary fixture directory");
            Self(path)
        }

        fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .expect("create a fresh fixture output");
            file.write_all(bytes).expect("write fixture output");
            path
        }
    }

    impl Drop for TempFixtureDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn read_official_fixture(variable: &str) -> (PathBuf, Vec<u8>) {
        let path = std::env::var_os(variable)
            .map(PathBuf::from)
            .unwrap_or_else(|| panic!("set {variable} to an extracted official client file"));
        let bytes = std::fs::read(&path).expect("read official fixture without changing it");
        (path, bytes)
    }

    fn node_syntax_check(path: &Path) {
        // --check parses without executing the client. Remove preload/loader
        // options inherited from the test runner so this remains a parse-only
        // check. Nothing here starts Electron, its backend, or a network request.
        let output = std::process::Command::new("node")
            .arg("--check")
            .arg(path)
            .env_remove("NODE_OPTIONS")
            .env_remove("NODE_PATH")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("node is required for this explicitly requested syntax check");
        let error: String = String::from_utf8_lossy(&output.stderr)
            .chars()
            .take(2400)
            .collect();
        assert!(output.status.success(), "node --check failed: {error}");
    }

    #[test]
    #[ignore = "requires AG_LOCAL_NATIVE_FIXTURE pointing to an extracted official Windows backend"]
    fn official_native_fixture_has_only_the_expected_byte_deltas() {
        let (source, original) = read_official_fixture("AG_LOCAL_NATIVE_FIXTURE");
        assert_eq!(
            inspect(PatchKind::Native, &original).unwrap(),
            PatchState::Original
        );
        let patched = transform(PatchKind::Native, &original).unwrap();
        assert_eq!(
            inspect(PatchKind::Native, &patched).unwrap(),
            PatchState::Patched
        );
        assert_eq!(patched.len(), original.len());
        let mut expected_offsets = Vec::new();
        let mut cursor = 0;
        while let Some(at) = find_bytes(&original, NATIVE_ORIGINAL, cursor) {
            expected_offsets.push(at + 3);
            cursor = at + NATIVE_ORIGINAL.len();
        }
        assert!(!expected_offsets.is_empty());
        let actual_offsets: Vec<_> = original
            .iter()
            .zip(&patched)
            .enumerate()
            .filter(|(_, (a, b))| a != b)
            .map(|(at, (a, b))| {
                assert_eq!((*a, *b), (b'l', b'x'));
                at
            })
            .collect();
        assert_eq!(actual_offsets, expected_offsets);
        for name in [b"https_proxy".as_slice(), b"HTTPS_PROXY", b"AG_LS_PROXY"] {
            assert_eq!(count_bytes(&original, name), count_bytes(&patched, name));
        }
        let pe = read_u32(&original, 0x3c).unwrap() as usize;
        let headers_size = read_u32(&original, pe + 24 + 60).unwrap() as usize;
        assert_eq!(&original[..headers_size], &patched[..headers_size]);
        let temporary = TempFixtureDir::new("native-verification");
        let output = temporary.write("patched-native.exe", &patched);
        assert_eq!(std::fs::read(output).unwrap(), patched);
        assert_eq!(
            std::fs::read(&source).unwrap(),
            original,
            "the source stays untouched"
        );
        println!(
            "Official native: bytes={}, replacements={}, https_proxy={}, HTTPS_PROXY={}, original_sha256={:x}, patched_sha256={:x}",
            original.len(),
            expected_offsets.len(),
            count_bytes(&original, b"https_proxy"),
            count_bytes(&original, b"HTTPS_PROXY"),
            Sha256::digest(&original),
            Sha256::digest(&patched),
        );
    }

    #[test]
    #[ignore = "requires AG_LOCAL_IDE_FIXTURE pointing to official main.js and node on PATH"]
    fn official_ide_fixture_and_transformed_js_both_parse() {
        let (source, original) = read_official_fixture("AG_LOCAL_IDE_FIXTURE");
        let temporary = TempFixtureDir::new("ide-verification");
        let original_path = temporary.write("original.js", &original);
        node_syntax_check(&original_path);
        assert_eq!(
            inspect(PatchKind::IdeJs, &original).unwrap(),
            PatchState::Original
        );
        let patched = transform(PatchKind::IdeJs, &original).unwrap();
        assert_eq!(
            inspect(PatchKind::IdeJs, &patched).unwrap(),
            PatchState::Patched
        );
        let patched_path = temporary.write("patched.js", &patched);
        node_syntax_check(&patched_path);
        assert_eq!(
            std::fs::read(&source).unwrap(),
            original,
            "the source stays untouched"
        );
        println!(
            "Official IDE: original_bytes={}, patched_bytes={}, original_sha256={:x}, patched_sha256={:x}; node --check passed for both",
            original.len(),
            patched.len(),
            Sha256::digest(&original),
            Sha256::digest(&patched),
        );
    }
}
