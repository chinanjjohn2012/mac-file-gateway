#!/bin/bash
# OS-only, copy-only recovery candidate for a NEW private preparation domain.
# Requires separate explicit Owner approval and reviewed source identity.
# Never re-arms the consumed event; never copies a grant, event, venv or state.
set -euo pipefail
umask 077
set -C
export LC_ALL=C
unset CDPATH

OLD_INPUT=8d8d9c53159335a4ffa88d4212b02c301cd23cc7b7f6e39eeeb80f4161688cdc
NEW_INPUT=003d04a7a588c17885ce0d01a1d46bd8570e030089cbcb8350d649abb1abd88d
OLD_FIXTURE=cfd5b97a614d8f60a21ad6c94e7fbbce2fc3e6b0312718ccad51f0ff7a45e5e1
# Derived from the exact INIT-003 plan Blob df1560ef4828930f488f1d6849ff317bce425305,
# old root and locked pytest 9.1.1. Expected 218 bytes; NOT a live rebaseline.
OLD_PIPFILE_SHA=243a3b8f226e290fdddcd8f14cd68cc1bed81dbcfd9a89287e55f993a0d53791
NEW_FIXTURE=baa3ce633a55e0b782d532e229a28bd7c0d04c8995ec409829edc427106da8c8
OLD_GRANT=4c2eef2d0857a62e7a7bf831e004e7b34e46ca1565a7b98b6d2999f000eabbd3
PRODUCT_SHA=64455ca2d9bedfd42db4f47aa5ed0a4a63a5b3612fea6d3e4bad169617dc18cf
WHEEL_SHA=dc69c1a55949deb977175db56c7d1758c9d6d5b69167d79ac7a510cddd09364a
SOURCES_SHA=7dfc31384b0522545974539003669f5680533e0bcec07a6f0d74446efc5e0846
PRODUCT_COUNT=441
WHEEL_COUNT=37
FIXTURE_COUNT=10
STARTED=$SECONDS

deny() { printf 'STATUS=BLOCKED_RECOVERY_STAGE_%s\nNATIVE=NOT_RUN\n' "$1" >&2; exit 78; }
sha() { local v; v=$(/usr/bin/shasum -a 256 "$1") || return 1; printf '%s\n' "${v%% *}"; }
stream_sha() { local v; v=$(/usr/bin/shasum -a 256) || return 1; printf '%s\n' "${v%% *}"; }
physical() { (cd -P -- "$1" && pwd -P); }
private_dir() {
    [[ -d "$1" && ! -L "$1" && "$(physical "$1")" = "$1" &&
       "$(/usr/bin/stat -f '%u:%Lp' "$1")" = "$uid:700" ]]
}
private_file() {
    [[ -f "$1" && ! -L "$1" && "$(physical "${1%/*}")" = "${1%/*}" &&
       "$(/usr/bin/stat -f '%u:%Lp:%l' "$1")" = "$uid:$2:1" ]]
}
exact() { private_file "$1" "$3" && [[ "$2" =~ ^[0-9a-f]{64}$ && "$(sha "$1")" = "$2" ]]; }
relative() {
    [[ "$1" =~ ^[a-zA-Z0-9._/-]+$ && "$1" != /* &&
       "/$1/" != *"/../"* && "/$1/" != *"/./"* && "/$1/" != *"//"* ]]
}
bounded() { [[ $((SECONDS - STARTED)) -lt 900 ]] || deny BUDGET; }
field() { /usr/bin/plutil -extract "$1" raw -expect string -o - "$old_grant"; }

[[ "$#" = 3 && "$1" = --stage-recovery-only ]] || deny CONSENT
uid=$(/usr/bin/id -u) || deny IDENTITY
[[ "$uid" = 501 && "$(/usr/bin/id -ru)" = "$uid" ]] || deny IDENTITY
[[ "$(/usr/bin/uname -s)" = Darwin && "$(/usr/bin/uname -m)" = arm64 &&
   "$(/usr/bin/sw_vers -productVersion)" = 26.6.2 &&
   "$(/usr/bin/sw_vers -buildVersion)" = 25G83 ]] || deny PLATFORM
names=$(compgen -e) || deny ENVIRONMENT
while IFS= read -r key; do
    case "$key" in
        PATH|HOME|LC_ALL|PWD|OLDPWD|SHLVL|_) ;;
        __CF_USER_TEXT_ENCODING) [[ "$__CF_USER_TEXT_ENCODING" =~ ^0x[0-9a-fA-F]+:(0x)?[0-9a-fA-F]+:(0x)?[0-9a-fA-F]+$ ]] || deny AMBIENT ;;
        *) [[ -z "${!key:-}" ]] || deny AMBIENT ;;
    esac
done <<< "$names"
[[ "$PATH" = /usr/bin:/bin:/usr/sbin:/sbin ]] || deny PATH
old="$2"; new="$3"
for root in "$old" "$new"; do
    [[ "$root" =~ ^/[a-zA-Z0-9_./-]+/mfg-local-m1\.[a-zA-Z0-9]+$ ]] || deny ROOT
done
[[ "$old" != "$new" && "${old%/*}" = "${new%/*}" &&
   "$(physical "${new%/*}")" = "${new%/*}" ]] || deny DOMAIN
parent="${new%/*}"
parent_owner=$(/usr/bin/stat -f '%u:%Lp' "$parent") || deny PARENT
mode="${parent_owner#*:}"
[[ "${parent_owner%%:*}" = "$uid" && "$mode" =~ ^[0-7]{3,4}$ ]] || deny PARENT
(( (8#$mode & 0022) == 0 )) || deny PARENT
[[ ! -e "$new" && ! -L "$new" ]] || deny NEW_EXISTS
control=$(physical "${BASH_SOURCE[0]%/*}/..") || deny CONTROL
[[ "$(pwd -P)" = "$control" &&
   "$control" != "$old" && "$control" != "$old/"* &&
   "$control" != "$new" && "$control" != "$new/"* &&
   "$old" != "$control/"* && "$new" != "$control/"* ]] || deny CONTROL
for dir in "$old" "$old/evidence" "$old/events" "$old/events/dependency-initialize" \
           "$old/product-source" "$old/fixtures" "$old/wheelhouse" "$old/wheel-acquisition" \
           "$old/evidence/initialization-grants" "$old/evidence/initialization-grants/$OLD_GRANT"; do
    private_dir "$dir" || deny OLD_DIRECTORY
done
old_grant="$old/evidence/initialization-grants/$OLD_GRANT/initialize-approval.json"
exact "$old_grant" "$OLD_GRANT" 600 || deny OLD_GRANT
marker="$old/events/dependency-initialize/consumed"
exact "$marker" "$(printf '%s\n' "$OLD_GRANT" | stream_sha)" 600 || deny OLD_EVENT
[[ "$(field root)" = "$old" && "$(field control)" = "$control" ]] || deny OLD_BINDING
host=$(/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice |
       /usr/bin/awk -F '"' '/"IOPlatformUUID"/ {n++;v=$4} END{if(n!=1 || v=="") exit 1; print v}' |
       stream_sha) || deny HOST
[[ "$host" = "$(field host_sha256)" ]] || deny HOST
# The old grant is historical identity evidence only, never new permission.
candidate="$old/evidence/inputs-candidate.tsv"
fixtures="$old/evidence/fixtures.sha256"
exact "$candidate" "$OLD_INPUT" 600 && exact "$fixtures" "$OLD_FIXTURE" 600 || deny ORIGINAL_LOCK
/usr/bin/awk -F '\t' -v r="$old" -v c="$control" -v u="$uid" '
 $1=="ROOT"{nr++;if(NF!=2||$2!=r)exit 1}
 $1=="CONTROL_DIRECTORY"{nc++;if(NF!=2||$2!=c)exit 1}
 $1=="UID"{nu++;if(NF!=2||$2!=u)exit 1}
 END{if(nr!=1||nc!=1||nu!=1)exit 1}
' "$candidate" || deny ORIGINAL_BINDING
new_fixtures=$(/usr/bin/awk -v old="$old" -v new="$new" '
 {p=substr($0,67);if(index(p,old "/fixtures/")!=1)exit 1;print substr($0,1,66) new substr(p,length(old)+1)}
' "$fixtures") || deny FIXTURE_REBIND
[[ "$(printf '%s\n' "$new_fixtures" | stream_sha)" = "$NEW_FIXTURE" ]] || deny FIXTURE_REBIND
new_candidate=$(/usr/bin/awk -F '\t' -v new="$new" -v f="$NEW_FIXTURE" '
 $1=="ROOT"{print "ROOT\t" new;next}
 $1=="FIXTURE_INVENTORY_SHA256"{print "FIXTURE_INVENTORY_SHA256\t" f;next}
 {print}
' "$candidate") || deny CANDIDATE_REBIND
[[ "$(printf '%s\n' "$new_candidate" | stream_sha)" = "$NEW_INPUT" ]] || deny CANDIDATE_REBIND
product="$control/tools/local_mvp_product_source.sha256"
wheel_lock="$control/tools/local_mvp_wheels_cp314_arm64.sha256"
[[ -f "$product" && ! -L "$product" && "$(sha "$product")" = "$PRODUCT_SHA" &&
   -f "$wheel_lock" && ! -L "$wheel_lock" && "$(sha "$wheel_lock")" = "$WHEEL_SHA" ]] || deny CONTROL_LOCK
declare -a rels digests modes
n=0
register() {
    relative "$1" && exact "$old/$1" "$2" "$3" || deny SOURCE_FILE
    rels[$n]="$1"; digests[$n]="$2"; modes[$n]="$3"; n=$((n+1))
    bounded
}
set_check() {
    local dir="$1" expected="$2" actual special
    actual=$(/usr/bin/find -P "$dir" -type f -print | /usr/bin/sort | stream_sha) || deny SOURCE_SET
    special=$(/usr/bin/find -P "$dir" ! -type f ! -type d -print) || deny SOURCE_SET
    [[ "$actual" = "$expected" && -z "$special" ]] || deny SOURCE_SET
}
# Copy only the fixed original synthetic files, archive bytes and staged product.
# No generated files or old event/control/approval state can enter the new root.
count=0
while IFS= read -r line; do
    hash="${line%% *}"; name="${line#*  }"
    [[ "$line" = "$hash  $name" && "$name" = "$old/fixtures/"* ]] || deny FIXTURE_ENTRY
    register "${name#"$old/"}" "$hash" 600
    count=$((count+1))
done < "$fixtures"
[[ "$count" = "$FIXTURE_COUNT" ]] || deny FIXTURE_COUNT
# Event 003 reached runtime installation only AFTER the prior plan wrote
# its root-specific Pipfile. Require that exact known old generated file,
# but never register it for copying. No wildcard or general extra-file skip.
old_pipfile="$old/fixtures/six/workspace/py-pipenv/Pipfile"
exact "$old_pipfile" "$OLD_PIPFILE_SHA" 600 || deny OLD_GENERATED_PIPFILE
old_fixture_set=$({ /usr/bin/awk '{print substr($0,67)}' "$fixtures"; printf '%s\n' "$old_pipfile"; } |
                  /usr/bin/sort | stream_sha) || deny SOURCE_SET
set_check "$old/fixtures" "$old_fixture_set"
count=0
while IFS= read -r line; do
    hash="${line%% *}"; name="${line#*  ./}"
    [[ "$line" = "$hash  ./$name" ]] || deny PRODUCT_ENTRY
    mode=600; [[ "$name" != tools/g05_ci_admission.py ]] || mode=700
    register "product-source/$name" "$hash" "$mode"
    count=$((count+1))
done < "$product"
[[ "$count" = "$PRODUCT_COUNT" ]] || deny PRODUCT_COUNT
register product-source/MANIFEST.sha256 "$PRODUCT_SHA" 600
set_check "$old/product-source" "$({ /usr/bin/awk -v old="$old" '{print old "/product-source/" substr($0,69)}' "$product"; printf '%s/product-source/MANIFEST.sha256\n' "$old"; } | /usr/bin/sort | stream_sha)"
count=0
while IFS= read -r line; do
    hash="${line%% *}"; name="${line#*  }"
    [[ "$line" = "$hash  $name" && "$name" =~ ^[a-zA-Z0-9_.-]+\.whl$ ]] || deny WHEEL_ENTRY
    register "wheelhouse/$name" "$hash" 600
    count=$((count+1))
done < "$wheel_lock"
[[ "$count" = "$WHEEL_COUNT" ]] || deny WHEEL_COUNT
set_check "$old/wheelhouse" "$(/usr/bin/awk -v old="$old" '{print old "/wheelhouse/" substr($0,67)}' "$wheel_lock" | /usr/bin/sort | stream_sha)"
register wheel-acquisition/sources.tsv "$SOURCES_SHA" 600
while read -r hash name; do
    register "evidence/$name" "$hash" 600
done <<'INVENTORIES'
345297502ac3320c6d2e5262348a78634bc2ef02a0fa83c57e065cfd68fb0f24 cpython_stdlib.sha256
cb6510452a78b7f589cb3a1b04265002e460971c8293683b2603819e53d8d27e cpython_stdlib.links
d648d73b5185c0244b5414854e8ec9267d51baac53e39b08fb55d55a1d87a329 pipenv_libexec.sha256
5662ff9536d98ad21ebe89a5190b1367b3fa07bd6b890763f5a810b04eff037d pipenv_libexec.links
64285e9169a955aec904700e3998c5a247a64e9644ad31f478515c15e3e87abc go_stdlib.sha256
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 go_stdlib.links
57c865622e9c9c06e7a48f9c26470345cdac2151fd6d5630e2139b223c4c0604 go_tools.sha256
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 go_tools.links
INVENTORIES
free=$(/bin/df -Pk "$parent" | /usr/bin/awk 'NR==2{print $4}') || deny DISK
[[ "$free" =~ ^[0-9]+$ && "$free" -ge 1048576 ]] || deny DISK
bounded
# First write: exclusive new root; no cleanup, reset or retry on partial output.
/bin/mkdir -m 700 "$new" || deny NEW_EXISTS
trap 'printf "STATUS=RECOVERY_STAGE_INCOMPLETE_NO_RETRY_OR_CLEANUP\nNATIVE=NOT_RUN\n" >&2' ERR
private_dir "$new" || deny NEW_DIRECTORY
/bin/mkdir -m 700 "$new/evidence" "$new/events" "$new/fixtures" "$new/product-source" "$new/wheelhouse" "$new/wheel-acquisition"
for ((i=0;i<n;i++)); do
    bounded
    rel="${rels[$i]}"; hash="${digests[$i]}"; mode="${modes[$i]}"
    exact "$old/$rel" "$hash" "$mode" || deny SOURCE_DRIFT
    dest="$new/$rel"
    /bin/mkdir -p "${dest%/*}"
    private_dir "${dest%/*}" || deny NEW_DIRECTORY
    /bin/cat "$old/$rel" > "$dest"
    /bin/chmod "$mode" "$dest"
    exact "$dest" "$hash" "$mode" || deny COPY_DRIFT
done
/bin/mkdir -p "$new/fixtures/six/workspace/go-project/bin"
printf '%s\n' "$new_candidate" > "$new/evidence/inputs-candidate.tsv"
printf '%s\n' "$new_fixtures" > "$new/evidence/fixtures.sha256"
exact "$new/evidence/inputs-candidate.tsv" "$NEW_INPUT" 600 &&
    exact "$new/evidence/fixtures.sha256" "$NEW_FIXTURE" 600 || deny NEW_LOCK
# Recheck the original generated evidence and exact old/new file sets.
# New fixtures must still be the ten originals only; the new initializer
# will create its own Pipfile. Partial output is never removed or retried.
set_check "$new/fixtures" "$(/usr/bin/awk '{print substr($0,67)}' "$new/evidence/fixtures.sha256" | /usr/bin/sort | stream_sha)"
set_check "$old/fixtures" "$old_fixture_set"
exact "$old_pipfile" "$OLD_PIPFILE_SHA" 600 &&
    exact "$candidate" "$OLD_INPUT" 600 && exact "$fixtures" "$OLD_FIXTURE" 600 &&
    exact "$old_grant" "$OLD_GRANT" 600 &&
    exact "$marker" "$(printf '%s\n' "$OLD_GRANT" | stream_sha)" 600 || deny ORIGINAL_DRIFT
printf 'EVIDENCE\tRECOVERY_COPY_ONLY_NOT_QUALIFIED\nOLD_GRANT_SHA256\t%s\nOLD_INPUT_SHA256\t%s\nNEW_INPUT_SHA256\t%s\nOLD_FIXTURE_SHA256\t%s\nNEW_FIXTURE_SHA256\t%s\n' \
    "$OLD_GRANT" "$OLD_INPUT" "$NEW_INPUT" "$OLD_FIXTURE" "$NEW_FIXTURE" > "$new/evidence/recovery-origin.tsv"
bounded
printf 'STATUS=RECOVERY_CANDIDATE_STAGED_NOT_QUALIFIED\nINPUT_CANDIDATE_SHA256=%s\nFIXTURE_SHA256=%s\nNATIVE=NOT_RUN\n' "$NEW_INPUT" "$NEW_FIXTURE"
