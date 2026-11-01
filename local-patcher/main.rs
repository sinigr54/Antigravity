//! The only executable target in this fork. Legacy networking code under src/
//! is deliberately absent from the module graph and the build dependencies.

mod discovery;
mod patches;
mod storage;

use discovery::{Installation, Target};
use std::collections::HashSet;
use std::ffi::OsString;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use storage::Mode;

const HELP: &str = r#"Antigravity Local Patch — Windows, собственный VPN

  ag-local-patch.exe                           Интерактивное меню
  ag-local-patch.exe status [--path ПУТЬ]       Только проверить файлы
  ag-local-patch.exe plan [--path ПУТЬ]         Показать план без записи
  ag-local-patch.exe apply [--path ПУТЬ]        Проверить и применить патч
  ag-local-patch.exe restore [--path ПУТЬ]      Вернуть проверенные оригиналы
  ag-local-patch.exe apply --yes               Применить без запроса в консоли
  ag-local-patch.exe restore --yes             Восстановить без запроса
  ag-local-patch.exe --help | --version

ПУТЬ — корень установки Antigravity/IDE или конкретный agy.exe /
language_server*.exe из поддерживаемого списка. С --path проверяется только
выбранная установка; без него — стандартные папки текущего пользователя.

Патчер работает локально и не настраивает сеть. Включите собственный VPN,
который охватывает Antigravity и его backend. Перед изменением файлов закройте
IDE/Desktop, терминалы с agy и дождитесь завершения обновления клиента.
Для установки в Program Files могут понадобиться права администратора.

Поддержка определяется по структуре и сигнатурам реальных файлов. Применённый
патч не означает, что вход/ответ модели уже проверены. После применения
запустите официальный клиент, войдите и проверьте запрос к модели.
Резервные копии сохраняются рядом с каждым файлом в *.ag-local-backups.
"#;

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Menu,
    Status,
    Plan,
    Apply,
    Restore,
    Help,
    Version,
}

#[derive(Debug)]
struct Options {
    command: Command,
    path: Option<PathBuf>,
    yes: bool,
}

fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Options, String> {
    let mut options = Options {
        command: Command::Menu,
        path: None,
        yes: false,
    };
    let mut args = args.into_iter();
    let mut command_seen = false;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--help" | "-h" | "help") => {
                options.command = Command::Help;
                return Ok(options);
            }
            Some("--version" | "-V" | "version") => {
                options.command = Command::Version;
                return Ok(options);
            }
            Some("--path") => {
                if options.path.is_some() {
                    return Err("Параметр --path можно указать только один раз".into());
                }
                let path = args.next().ok_or("После --path нужен путь")?;
                if path.is_empty() {
                    return Err("Путь не может быть пустым".into());
                }
                options.path = Some(PathBuf::from(path));
            }
            Some("--yes" | "-y") => options.yes = true,
            Some("status" | "plan" | "apply" | "restore") if !command_seen => {
                command_seen = true;
                options.command = match arg.to_str().unwrap() {
                    "status" => Command::Status,
                    "plan" => Command::Plan,
                    "apply" => Command::Apply,
                    _ => Command::Restore,
                };
            }
            _ => {
                return Err(format!(
                    "Неизвестный или лишний аргумент: {}. См. --help",
                    arg.to_string_lossy()
                ))
            }
        }
    }
    if options.yes && !matches!(options.command, Command::Apply | Command::Restore) {
        return Err("--yes допустим только вместе с apply или restore".into());
    }
    Ok(options)
}

fn print_installations(installs: &[Installation]) {
    let mut warnings_seen = HashSet::new();
    for inst in installs {
        println!("\n{}\n  {}", inst.label, inst.root.display());
        for warning in &inst.warnings {
            if warnings_seen.insert(warning) {
                println!("  Внимание: {warning}");
            }
        }
        for blocker in &inst.blockers {
            println!("  Проблема установки: {blocker}");
        }
    }
}

fn targets(installs: &[Installation]) -> Vec<Target> {
    let mut seen = HashSet::new();
    installs
        .iter()
        .flat_map(|inst| inst.targets.iter())
        .filter(|target| seen.insert(target.path.clone()))
        .cloned()
        .collect()
}

fn check_installations(installs: &[Installation]) -> Result<(), String> {
    if installs.is_empty() {
        return Err("Установка не найдена. Установите официальный Antigravity либо укажите её папку через --path. Для IDE с backend в .gemini сначала дайте самому клиенту скачать backend через ваш VPN.".into());
    }
    if installs.iter().any(|inst| !inst.blockers.is_empty()) {
        return Err("Есть неподдерживаемые или неполные установки. Ничего не применено. Устраните причины выше либо выберите нужную установку через --path.".into());
    }
    if targets(installs).is_empty() {
        return Err("Нет файлов для проверки. Успешное применение не заявляется.".into());
    }
    Ok(())
}

fn confirm(prompt: &str) -> Result<bool, String> {
    if !io::stdin().is_terminal() {
        return Err("Для изменения файлов в неинтерактивном режиме требуется --yes. Сначала можно выполнить plan.".into());
    }
    print!("{prompt} [y/N]: ");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut answer = String::new();
    io::stdin()
        .read_line(&mut answer)
        .map_err(|e| e.to_string())?;
    Ok(matches!(
        answer.trim().to_lowercase().as_str(),
        "y" | "yes" | "д" | "да"
    ))
}

fn run(options: Options) -> Result<(), String> {
    match options.command {
        Command::Help => {
            print!("{HELP}");
            return Ok(());
        }
        Command::Version => {
            println!(
                "ag-local-patch {} (offline, Windows)",
                env!("CARGO_PKG_VERSION")
            );
            return Ok(());
        }
        Command::Menu => return menu(options.path),
        _ => {}
    }
    let installs = discovery::discover(options.path.as_deref())?;
    print_installations(&installs);
    if options.command == Command::Status {
        let mut problems = Vec::new();
        for target in targets(&installs) {
            match storage::describe(&target) {
                Ok(description) => println!("  {}\n    {description}", target.path.display()),
                Err(error) => {
                    println!("  {}\n    ОСТАНОВКА: {error}", target.path.display());
                    problems.push(error);
                }
            }
        }
        check_installations(&installs)?;
        if !problems.is_empty() {
            return Err("Некоторые файлы не прошли проверку. Status ничего не меняет.".into());
        }
        println!("\nПроверка файлов завершена. Сеть, аккаунт и ответ модели этой командой не проверяются.");
        return Ok(());
    }

    if options.command == Command::Restore {
        if targets(&installs).is_empty() {
            return Err("Нет найденных файлов для проверенного отката. Укажите сохранившуюся установку или конкретный backend через --path.".into());
        }
        // A missing backend or a partially updated installation must not
        // prevent restoring other discovered files with a verified journal.
        // Storage still rejects unknown edits and mismatched current bytes.
    } else {
        check_installations(&installs)?;
    }
    let mode = if options.command == Command::Restore {
        Mode::Restore
    } else {
        Mode::Apply
    };
    let mut plans = Vec::new();
    let mut errors = Vec::new();
    for target in targets(&installs) {
        match storage::prepare(&target, mode) {
            Ok(Some(plan)) => plans.push(plan),
            Ok(None) => println!("  Уже в нужном состоянии: {}", target.path.display()),
            Err(error) => errors.push(format!("{}: {error}", target.path.display())),
        }
    }
    if !errors.is_empty() {
        return Err(format!(
            "Предварительная проверка не пройдена. Файлы не изменены:\n{}",
            errors.join("\n")
        ));
    }
    for plan in &plans {
        println!(
            "\n  Файл: {}\n  SHA-256 до:    {}\n  SHA-256 после: {}\n  Копии: {}",
            plan.path.display(),
            plan.before_hash(),
            plan.after_hash(),
            storage::backup_dir(&plan.path).display()
        );
    }
    if options.command == Command::Plan {
        println!("\nПлан: {} файл(а). Запись не выполнялась.", plans.len());
        return Ok(());
    }
    if plans.is_empty() {
        println!("\nИзменения не требуются; состояние файлов проверено.");
        return Ok(());
    }
    if !cfg!(windows) {
        return Err("Изменение установок разрешено только в Windows. На этой ОС доступны status/plan и тесты на синтетических файлах.".into());
    }
    println!("\nЗакройте Antigravity, backend/agy и дождитесь завершения обновления клиента.");
    if !options.yes
        && !confirm(if mode == Mode::Apply {
            "Применить показанный план?"
        } else {
            "Восстановить проверенные оригиналы?"
        })?
    {
        println!("Отменено. Файлы не изменены.");
        return Ok(());
    }
    storage::execute(&plans)?;
    println!(
        "\n{} {} файл(а). Результат записан и проверен.",
        if mode == Mode::Apply {
            "Пропатчено"
        } else {
            "Восстановлено"
        },
        plans.len()
    );
    if mode == Mode::Apply {
        println!("Включите собственный VPN и запустите официальный Antigravity. Проверьте вход и ответ модели. Успех патча подтверждает изменение файлов, а не доступность сервиса.");
    } else {
        println!("Восстановлены точные исходные байты этой версии. Резервные копии оставлены для проверки.");
    }
    Ok(())
}

fn menu(mut path: Option<PathBuf>) -> Result<(), String> {
    if !io::stdin().is_terminal() {
        return run(Options {
            command: Command::Status,
            path,
            yes: false,
        });
    }
    loop {
        println!("\nAntigravity Local Patch {}\nСеть: ваш VPN; у патчера нет собственного сетевого маршрута.", env!("CARGO_PKG_VERSION"));
        println!(
            "Путь: {}",
            path.as_ref().map_or_else(
                || "автоматический поиск".into(),
                |p| p.display().to_string()
            )
        );
        println!("1 — проверить\n2 — применить локальный патч\n3 — восстановить оригиналы\n4 — выбрать путь\n5 — показать план\n0 — выход");
        print!("> ");
        io::stdout().flush().map_err(|e| e.to_string())?;
        let mut line = String::new();
        if io::stdin()
            .read_line(&mut line)
            .map_err(|e| e.to_string())?
            == 0
        {
            return Ok(());
        }
        let command = match line.trim() {
            "0" => return Ok(()),
            "1" => Command::Status,
            "2" => Command::Apply,
            "3" => Command::Restore,
            "5" => Command::Plan,
            "4" => {
                print!("Папка установки или backend EXE (пусто — автопоиск): ");
                io::stdout().flush().map_err(|e| e.to_string())?;
                let mut selected = String::new();
                io::stdin()
                    .read_line(&mut selected)
                    .map_err(|e| e.to_string())?;
                let selected = selected.trim().trim_matches('"');
                path = (!selected.is_empty()).then(|| PathBuf::from(selected));
                continue;
            }
            _ => {
                println!("Выберите номер от 0 до 5.");
                continue;
            }
        };
        if let Err(error) = run(Options {
            command,
            path: path.clone(),
            yes: false,
        }) {
            eprintln!("\nОШИБКА: {error}");
        }
    }
}

fn main() {
    if let Err(error) = parse(std::env::args_os().skip(1)).and_then(run) {
        eprintln!("\nОШИБКА: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line_requires_an_explicit_mutating_command_for_yes() {
        assert!(parse([OsString::from("--yes")]).is_err());
        assert!(parse([OsString::from("apply"), OsString::from("restore")]).is_err());
        let opts =
            parse(["apply", "--path", "C:\\Программы\\Antigravity", "--yes"].map(OsString::from))
                .unwrap();
        assert_eq!(opts.command, Command::Apply);
        assert!(opts.yes);
        assert_eq!(opts.path, Some(PathBuf::from("C:\\Программы\\Antigravity")));
    }

    #[test]
    fn blocked_installation_prevents_success_even_with_some_targets() {
        let installation = Installation {
            root: PathBuf::from("fixture"),
            label: "IDE".into(),
            targets: vec![Target {
                path: PathBuf::from("agy.exe"),
                kind: patches::PatchKind::Native,
            }],
            warnings: Vec::new(),
            blockers: vec!["missing required JS".into()],
        };
        assert!(check_installations(&[installation]).is_err());
        assert!(check_installations(&[]).is_err());
    }
}
