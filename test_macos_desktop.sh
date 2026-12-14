#!/bin/bash
# Integration check on a disposable copy. Never pass the installation to apply.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
app=/Applications/Antigravity.app
here="$(cd "$(dirname "$0")" && pwd -P)"
tool="${1:-$here/ag-local-patch}"
if [[ $# == 0 && ! -x "$tool" ]]; then tool="$here/target/macos/ag-local-patch"; fi
if [[ "$tool" != /* ]]; then tool="$PWD/$tool"; fi
[[ -x "$tool" ]] || { echo "Нет исполняемого файла $tool. Распакуйте весь архив или запустите sh build_macos.sh." >&2; exit 1; }
temp=''
finish() {
    result=$?
    trap - EXIT
    if [[ "$temp" == /private/tmp/ag-trial.* && -d "$temp" ]]; then
        rm -rf -- "$temp"
    fi
    if (( result != 0 )); then
        echo 'Проверка остановлена. Рабочая установка не изменена.'
    fi
    if [[ -t 0 && "$0" == *.command ]]; then
        read -r -p 'Нажмите Enter для выхода. ' answer || true
    fi
    exit "$result"
}
trap finish EXIT
echo 'Проверка Desktop на временной копии. Требуется до 1,5 ГБ свободного места.'
"$tool" --version
codesign --verify --deep --strict -R='anchor apple generic and identifier "com.google.antigravity" and certificate leaf[subject.OU] = "EQHXZ8M8AV"' "$app"
temp=$(mktemp -d /private/tmp/ag-trial.XXXXXXXX)
copy="$temp/Antigravity.app"
ditto "$app" "$copy"
server=Contents/Resources/bin/language_server
main=Contents/MacOS/Antigravity
"$tool" apply --path "$copy" --yes
"$tool" status --path "$copy"
cmp "$app/$main" "$copy/$main"
if cmp -s "$app/$server" "$copy/$server"; then
    echo 'Backend не изменился.'
    exit 1
fi
echo 'Проверяю запуск backend и загрузку Electron без открытия окна.'
cd "$temp"
env -i HOME="$temp" TMPDIR="$temp" PATH="$PATH" "$copy/$server" --stamp | grep '^Built at CL:'
env -i HOME="$temp" TMPDIR="$temp" PATH="$PATH" ELECTRON_RUN_AS_NODE=1 \
    "$copy/$main" -p '"Electron "+process.versions.electron' | grep -E '^Electron [0-9]+\.'
cd /
"$tool" restore --path "$copy" --yes
cmp "$app/$server" "$copy/$server"
codesign --verify --deep --strict "$copy"
echo 'Применение, запуск компонентов и откат на копии прошли. Оригинал не изменён.'
