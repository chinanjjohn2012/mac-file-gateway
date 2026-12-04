#!/bin/bash
# LOCAL Rev1.2: preparation-only candidate, NOT a first-foreign controller.
# Fixed user-reported tools; do not run them, Git, pip or any product imports.
set -euo pipefail
umask 077
set -C
export LC_ALL=C
unset CDPATH
PRODUCT_HEAD=6b984e5a7ffb6dc80c96bb33841465503ad6b584
PRODUCT_TREE=bcd0340ac4903012c8f6caa5026954342142e3c8
PRODUCT_MANIFEST_SHA=64455ca2d9bedfd42db4f47aa5ed0a4a63a5b3612fea6d3e4bad169617dc18cf
PRODUCT_COUNT=441
PY_ALIAS=/opt/homebrew/bin/python3
PY_TARGET=/opt/homebrew/Cellar/python@3.14/3.14.7/Frameworks/Python.framework/Versions/3.14/bin/python3.14
PY_SHA=87d4df53fd91304be5bac391fb204643c36b7df2023c04a0953bcbc7d4fdf634
PIP_ALIAS=/opt/homebrew/bin/pipenv
PIP_TARGET=/opt/homebrew/Cellar/pipenv/2026.7.1/libexec/bin/pipenv
PIP_SHA=5e30c5f6fb6d3901b382443d8af985cd1aef7493e05874792cb36ae577c57780
PIP_INTERPRETER=/opt/homebrew/Cellar/pipenv/2026.7.1/libexec/bin/python
GO_ROOT=/usr/local/go
GO_SHA=d2b119907caae4d24fa3f0c078b73cf6aafe966920f02da1380342feb44a8ac1
GO_VERSION=go1.24.11

blocked() { printf 'STATUS=BLOCKED_PREPARATION_%s\nNATIVE=NOT_RUN\n' "$1" >&2; exit 78; }
sha() {
    local result
    result=$(/usr/bin/shasum -a 256 "$1") || return 1
    result=${result%% *}
    [[ "$result" =~ ^[0-9a-f]{64}$ ]] || return 1
    printf '%s\n' "$result"
}
physical_dir() { (cd -P -- "$1" && pwd -P); }
safe_text_path() { [[ "$1" = /* && "$1" != *$'\n'* && "$1" != *$'\r'* && "$1" != *$'\t'* && "$1" != *\\* ]]; }
resolve_file() {
    local path="$1" parent link i
    for ((i=0;i<32;i++)); do
        safe_text_path "$path" || return 1
        parent=$(physical_dir "${path%/*}") || return 1
        path="$parent/${path##*/}"
        if [[ -L "$path" ]]; then
            link=$(/usr/bin/readlink "$path") || return 1
            if [[ "$link" = /* ]]; then path="$link"; else path="$parent/$link"; fi
        else
            [[ -f "$path" && -x "$path" ]] || return 1
            printf '%s\n' "$path"
            return 0
        fi
    done
    return 1
}
check_tool() {
    local actual
    actual=$(resolve_file "$1") || blocked TOOL_PATH
    [[ "$actual" = "$2" && "$(sha "$actual")" = "$3" ]] || blocked TOOL_DRIFT
}
plain_file() {
    local root="$1" relative="$2" part
    [[ "$relative" =~ ^[a-zA-Z0-9._/-]+$ && "$relative" != /* ]] || return 1
    while [[ "$relative" = */* ]]; do
        part=${relative%%/*}
        [[ -n "$part" && "$part" != . && "$part" != .. ]] || return 1
        root="$root/$part"
        [[ -d "$root" && ! -L "$root" ]] || return 1
        relative=${relative#*/}
    done
    [[ -n "$relative" && "$relative" != . && "$relative" != .. && -f "$root/$relative" && ! -L "$root/$relative" ]]
}

[[ "$#" = 3 && "$1" = --confirm-preparation-only ]] || blocked CONSENT
uid=$(/usr/bin/id -ru) || blocked IDENTITY
euid=$(/usr/bin/id -u) || blocked IDENTITY
[[ "$3" =~ ^[1-9][0-9]*$ && "$uid" = "$3" && "$euid" = "$uid" ]] || blocked IDENTITY
[[ "$(/usr/bin/uname -s)" = Darwin && "$(/usr/bin/uname -m)" = arm64 ]] || blocked PLATFORM
os_version=$(/usr/bin/sw_vers -productVersion) || blocked PLATFORM
os_build=$(/usr/bin/sw_vers -buildVersion) || blocked PLATFORM
[[ "$os_version" =~ ^[0-9]+(\.[0-9]+)+$ && "$os_build" =~ ^[0-9a-zA-Z]+$ ]] || blocked PLATFORM
# The documented invocation uses a clean environment for OS-only preparation.
# This does not qualify the later product parent environment.
while IFS= read -r key; do
    case "$key" in
        PATH|HOME|LC_ALL|PWD|OLDPWD|SHLVL|_) ;;
        __CF_USER_TEXT_ENCODING) [[ "$__CF_USER_TEXT_ENCODING" =~ ^0x[0-9a-fA-F]+:(0x)?[0-9a-fA-F]+:(0x)?[0-9a-fA-F]+$ ]] || blocked AMBIENT_ENV ;;
        *) [[ -z "${!key:-}" ]] || blocked AMBIENT_ENV ;;
    esac
done < <(compgen -e)
[[ "$PATH" = /usr/bin:/bin:/usr/sbin:/sbin ]] || blocked AMBIENT_PATH
control=$(physical_dir "${BASH_SOURCE[0]%/*}/..") || blocked CONTROL_PATH
safe_text_path "$control" || blocked CONTROL_PATH
[[ "$(pwd -P)" = "$control" ]] || blocked CONTROL_CWD
parent="$2"
safe_text_path "$parent" || blocked PARENT_PATH
[[ "$parent" != / && "$parent" = "$(physical_dir "$parent")" && "$parent" != "$control" && "$parent" != "$control/"* ]] || blocked PARENT_PATH
owner_mode=$(/usr/bin/stat -f '%u:%Lp' "$parent") || blocked PARENT_STAT
mode=${owner_mode#*:}
[[ "${owner_mode%%:*}" = "$uid" && "$mode" =~ ^[0-7]{3,4}$ ]] || blocked PARENT_OWNER
(( (8#$mode & 0022) == 0 )) || blocked PARENT_WRITABLE
plain_file "$control" tools/local_mvp_product_source.sha256 || blocked PRODUCT_MANIFEST
plain_file "$control" MANIFEST.sha256 || blocked CONTROL_MANIFEST
plain_file "$control" tools/local_mvp_prepare.sh || blocked PREPARATION_SOURCE
manifest="$control/tools/local_mvp_product_source.sha256"
[[ "$(sha "$manifest")" = "$PRODUCT_MANIFEST_SHA" ]] || blocked PRODUCT_MANIFEST
check_tool "$PY_ALIAS" "$PY_TARGET" "$PY_SHA"
check_tool "$PIP_ALIAS" "$PIP_TARGET" "$PIP_SHA"
check_tool "$GO_ROOT/bin/go" "$GO_ROOT/bin/go" "$GO_SHA"
IFS= read -r shebang < "$PIP_TARGET" || blocked PIPENV_SHEBANG
[[ "$shebang" = "#!$PIP_INTERPRETER" ]] || blocked PIPENV_SHEBANG
pip_python=$(resolve_file "$PIP_INTERPRETER") || blocked PIPENV_INTERPRETER
case "$pip_python" in
    /opt/homebrew/Cellar/python@*/*/Frameworks/Python.framework/Versions/*/bin/python*) ;;
    *) blocked PIPENV_INTERPRETER_PATH ;;
esac
[[ ! -L "$GO_ROOT/VERSION" && -f "$GO_ROOT/VERSION" ]] || blocked GO_VERSION
IFS= read -r go_version < "$GO_ROOT/VERSION" || blocked GO_VERSION
[[ "$go_version" = "$GO_VERSION" ]] || blocked GO_VERSION

root=$(/usr/bin/mktemp -d "$parent/mfg-local-m1.XXXXXXXX") || blocked CREATE_ROOT
printf 'PREPARATION_ROOT=%s\n' "$root"
trap 'printf "%s\n" "PREPARATION_INCOMPLETE_NO_RETRY_OR_CLEANUP" "NATIVE=NOT_RUN" >&2' ERR
[[ ! -L "$root" && "$root" = "$(physical_dir "$root")" && "$(/usr/bin/stat -f '%u:%Lp' "$root")" = "$uid:700" ]] || blocked PRIVATE_ROOT
/bin/mkdir -m 700 "$root/product-source" "$root/fixtures" "$root/events" "$root/evidence"
lock="$root/evidence/inputs-candidate.tsv"
control_manifest_digest=$(sha "$control/MANIFEST.sha256") || blocked CONTROL_MANIFEST
prep_digest=$(sha "$control/tools/local_mvp_prepare.sh") || blocked PREPARATION_SOURCE
{
    printf 'EVIDENCE\tPREPARATION_CANDIDATE_ONLY\n'
    printf 'PRODUCT_EXPECTED_HEAD\t%s\nPRODUCT_EXPECTED_TREE\t%s\n' "$PRODUCT_HEAD" "$PRODUCT_TREE"
    printf 'DESIGN_AMENDMENT_BLOB\t5c405c77e49d96ca778dcebea1831e1a2eda9011\n'
    printf 'DESIGN_AMENDMENT_SHA256\t91e7c782dcce65ad1db7c4af7758338da6f18ce4af450263b83fb2d530de7d90\n'
    printf 'DESIGN_PARENT_BLOB\t3aabbb1488c8d2aa5d0e7d2e19b579d63388dfd0\n'
    printf 'DESIGN_PARENT_SHA256\t513b2d23614f2474eae902a3cf2f08497baeb944eafaa3d230f7c4086ac69c85\n'
    printf 'PLATFORM\tDarwin\nARCH\tarm64\nMACOS_VERSION\t%s\nMACOS_BUILD\t%s\n' "$os_version" "$os_build"
    printf 'UID\t%s\nCONTROL_DIRECTORY\t%s\nROOT\t%s\n' "$uid" "$control" "$root"
    printf 'CONTROL_MANIFEST_CANDIDATE_SHA256\t%s\n' "$control_manifest_digest"
    printf 'PREPARATION_SOURCE_SHA256\t%s\n' "$prep_digest"
    printf 'CONTROL_HEAD_AND_CLEAN_TREE\tNOT_ATTESTED\n'
    printf 'PRODUCT_MANIFEST_SHA256\t%s\n' "$PRODUCT_MANIFEST_SHA"
    printf 'GO_VERSION_FILE_CLAIM\t%s\n' "$go_version"
} > "$lock"
# Exact non-Manifest product files are identical on the pinned product and
# current control Trees. Copy only the expected list, never ignored files.
count=0
while IFS= read -r line; do
    digest=${line%% *}
    rel=${line#*  ./}
    [[ "$digest" =~ ^[0-9a-f]{64}$ && "$line" = "$digest  ./$rel" ]] || blocked PRODUCT_ENTRY
    plain_file "$control" "$rel" || blocked PRODUCT_SOURCE_PATH
    src="$control/$rel"
    dest="$root/product-source/$rel"
    [[ ! -e "$dest" && ! -L "$dest" && "$(sha "$src")" = "$digest" ]] || blocked PRODUCT_SOURCE_DRIFT
    if [[ "$rel" = tools/g05_ci_admission.py ]]; then
        [[ -x "$src" ]] || blocked PRODUCT_MODE
        filemode=700
    else
        [[ ! -x "$src" ]] || blocked PRODUCT_MODE
        filemode=600
    fi
    /bin/mkdir -p "${dest%/*}"
    /bin/cat "$src" > "$dest"
    /bin/chmod "$filemode" "$dest"
    [[ "$(sha "$dest")" = "$digest" ]] || blocked PRODUCT_COPY_DRIFT
    count=$((count+1))
done < "$manifest"
[[ "$count" = "$PRODUCT_COUNT" ]] || blocked PRODUCT_COUNT
/bin/cat "$manifest" > "$root/product-source/MANIFEST.sha256"
/bin/chmod 600 "$root/product-source/MANIFEST.sha256"
[[ "$(sha "$root/product-source/MANIFEST.sha256")" = "$PRODUCT_MANIFEST_SHA" ]] || blocked PRODUCT_COPY_DRIFT
printf 'PRODUCT_SOURCE_FILES\t%s\nPRODUCT_SOURCE_MODE\tMANIFEST_VERIFIED_STAGED_BYTES_NOT_GIT_CHECKOUT\n' "$count" >> "$lock"

# Same fixed synthetic initial bytes as local_mvp_acceptance.py. No fake
# Pipfile/lock/venv, no Git initialization, no runtime or private state yet.
six="$root/fixtures/six/workspace"
mixed="$root/fixtures/mixed/workspace"
/bin/mkdir -p "$six/py-direct/src" "$six/py-pipenv" "$six/go-project/cmd/app" "$six/go-project/bin" "$mixed/py-direct"
: > "$six/py-direct/src/__init__.py"
printf 'ANSWER = 42\n' > "$six/py-direct/src/example.py"
printf 'from src.example import ANSWER\ndef test_fixture(): assert ANSWER == 42\n' > "$six/py-direct/test_fixture.py"
printf 'def test_fixture(): assert 21 * 2 == 42\n' > "$six/py-pipenv/test_fixture.py"
printf 'module example.invalid/disposable\n\ngo 1.23.0\n' > "$six/go-project/go.mod"
printf 'package fixture\nconst Answer = 42\n' > "$six/go-project/fixture.go"
printf 'package fixture\nimport "testing"\nfunc TestFixture(t *testing.T) { if Answer != 42 { t.Fatal("fixture") } }\n' > "$six/go-project/fixture_test.go"
printf 'package main\nfunc main() {}\n' > "$six/go-project/cmd/app/main.go"
printf 'INITIAL\n' > "$mixed/py-direct/safe.txt"
printf "import time\nfrom pathlib import Path\ndef test_native_overlap():\n    Path(__file__).with_name('native-started.marker').write_text('STARTED')\n    time.sleep(15)\n    assert 6 * 7 == 42\n" > "$mixed/py-direct/test_native_overlap.py"
/usr/bin/find -P "$root/fixtures" -type f -exec /usr/bin/shasum -a 256 {} + | /usr/bin/sort > "$root/evidence/fixtures.sha256"
fixture_digest=$(sha "$root/evidence/fixtures.sha256") || blocked FIXTURE_HASH
fixture_count=$(/usr/bin/awk 'END {print NR}' "$root/evidence/fixtures.sha256") || blocked FIXTURE_COUNT
[[ "$fixture_count" = 10 ]] || blocked FIXTURE_COUNT
printf 'FIXTURE_INVENTORY_SHA256\t%s\n' "$fixture_digest" >> "$lock"

record_file() {
    local label="$1" path="$2" value metadata
    safe_text_path "$path" || blocked INPUT_PATH
    if [[ ! -f "$path" || -L "$path" || "$(physical_dir "${path%/*}")" != "${path%/*}" ]]; then
        printf '%s\tMISSING_OR_NONCANONICAL\n' "$label" >> "$lock"
        return 0
    fi
    metadata=$(/usr/bin/stat -f '%u:%g:%Lp:%z' "$path") || blocked INPUT_STAT
    value=$(sha "$path") || blocked INPUT_HASH
    printf '%s\t%s\t%s\t%s\n' "$label" "$path" "$metadata" "$value" >> "$lock"
}
# Inventory only the known tool installation trees, never arbitrary HOME,
# cache, SSH, Keychain, or real projects. No following symlinks, no imports.
# These are candidate installed-file inventories, not trusted provenance
# or proof of the actual runtime import/compile selection.
inventory() {
    local label="$1" path="$2" files links files_digest links_digest
    safe_text_path "$path" || blocked INPUT_PATH
    if [[ ! -d "$path" || -L "$path" || "$(physical_dir "$path")" != "$path" ]]; then
        printf '%s\tMISSING_OR_NONCANONICAL\n' "$label" >> "$lock"
        return 0
    fi
    files="$root/evidence/$label.sha256"
    links="$root/evidence/$label.links"
    /usr/bin/find -P "$path" -type f -exec /usr/bin/shasum -a 256 {} + | /usr/bin/sort > "$files"
    /usr/bin/find -P "$path" -type l -print | /usr/bin/sort > "$links"
    files_digest=$(sha "$files") || blocked INVENTORY_HASH
    links_digest=$(sha "$links") || blocked INVENTORY_HASH
    printf '%s\t%s\t%s\t%s\n' "$label" "$path" "$files_digest" "$links_digest" >> "$lock"
}
record_file CPYTHON_BINARY "$PY_TARGET"
record_file CPYTHON_FRAMEWORK "${PY_TARGET%/bin/*}/Python"
record_file PIPENV_ENTRY "$PIP_TARGET"
record_file PIPENV_PYTHON "$pip_python"
record_file GO_BINARY "$GO_ROOT/bin/go"
record_file GO_VERSION_FILE "$GO_ROOT/VERSION"
record_file GO_COMPILE "$GO_ROOT/pkg/tool/darwin_arm64/compile"
record_file GO_LINK "$GO_ROOT/pkg/tool/darwin_arm64/link"
record_file GO_ASM "$GO_ROOT/pkg/tool/darwin_arm64/asm"
record_file SYSTEM_GIT_CANDIDATE /usr/bin/git
inventory cpython_stdlib "${PY_TARGET%/bin/*}/lib/python3.14"
if [[ "$pip_python" != "$PY_TARGET" ]]; then
    pip_framework=${pip_python%/bin/*}
    record_file PIPENV_PYTHON_FRAMEWORK "$pip_framework/Python"
    for stdlib in "$pip_framework"/lib/python[0-9]*; do
        [[ -d "$stdlib" ]] || continue
        inventory pipenv_python_stdlib "$stdlib"
        break
    done
fi
# libexec is the explicit Homebrew Pipenv release, not a user project.
inventory pipenv_libexec "${PIP_TARGET%/bin/*}"
inventory go_stdlib "$GO_ROOT/src"
inventory go_tools "$GO_ROOT/pkg/tool/darwin_arm64"
# The ordinary Python global site path is candidate metadata only; it may
# contain links into unrelated formulae. Do not walk it or read HOME caches.
site=/opt/homebrew/lib/python3.14/site-packages
for package in pytest mcp starlette uvicorn httpx httpx2; do
    found=0
    if [[ -d "$site" && ! -L "$site" && "$(physical_dir "$site")" = "$site" ]]; then
        for metadata in "$site"/"$package"-*.dist-info/METADATA; do
            [[ -f "$metadata" && ! -L "$metadata" && ! -L "${metadata%/*}" ]] || continue
            record_file "GLOBAL_SITE_${package}_METADATA" "$metadata"
            record_file "GLOBAL_SITE_${package}_RECORD" "${metadata%/*}/RECORD"
            found=1
        done
    fi
    [[ "$found" = 1 ]] || printf 'GLOBAL_SITE_%s\tNOT_OBSERVED\n' "$package" >> "$lock"
done
# Recheck the original three selected aliases and bytes after collection.
check_tool "$PY_ALIAS" "$PY_TARGET" "$PY_SHA"
check_tool "$PIP_ALIAS" "$PIP_TARGET" "$PIP_SHA"
check_tool "$GO_ROOT/bin/go" "$GO_ROOT/bin/go" "$GO_SHA"
{
    printf 'PIPENV_FIXTURE_PIPFILE_LOCK_VENV\tNOT_PREPARED\n'
    printf 'MIXED_LOCAL_GIT\tNOT_PREPARED\n'
    printf 'ACTUAL_SELECTED_SITE_CACHE_IMPORT_AND_INSTALL_PROVENANCE\tNOT_ATTESTED\n'
    printf 'N1_L\tNOT_QUALIFIED\nFIRST_FOREIGN\tNOT_AUTHORIZED\nNATIVE\tNOT_RUN\n'
} >> "$lock"
lock_digest=$(sha "$lock") || blocked CANDIDATE_HASH
printf 'PRODUCT_SOURCE_FILES=%s\nFIXTURE_FILES=%s\nINPUT_CANDIDATE_SHA256=%s\n' "$count" "$fixture_count" "$lock_digest"
printf '%s\n' 'PIPENV_FIXTURE=NOT_PREPARED' 'MIXED_GIT=NOT_PREPARED' 'NATIVE=NOT_RUN' 'STATUS=PREPARATION_CANDIDATE_CREATED_NOT_QUALIFIED'
