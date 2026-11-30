#!/bin/bash
# LOCAL-M1 CPython 3.14 ARM64 wheel acquisition ONLY. No Python/Pipenv/Go/Git.
# A fixed user-prepared root and independently pinned wheel hashes are required.
# Network: exact PyPI release JSON and exact files.pythonhosted.org wheel URL.
# No redirects, proxy, retry, package import, extraction, install or native grant.
set -euo pipefail
umask 077
set -C
export LC_ALL=C
unset CDPATH
LOCK_SHA=dc69c1a55949deb977175db56c7d1758c9d6d5b69167d79ac7a510cddd09364a
CANDIDATE_SHA=d0e7078e07e6e8b3b673eff238382d29e506d0d46fa965d0e0135093bfd1a075
COUNT=37
STARTED_SECONDS=$SECONDS
ACQUISITION_BUDGET=900

deny() { printf 'STATUS=BLOCKED_WHEEL_%s\nNATIVE=NOT_RUN\n' "$1" >&2; exit 78; }
sha() {
    local value
    value=$(/usr/bin/shasum -a 256 "$1") || return 1
    value=${value%% *}
    [[ "$value" =~ ^[0-9a-f]{64}$ ]] || return 1
    printf '%s\n' "$value"
}
physical() { (cd -P -- "$1" && pwd -P); }
private_dir() {
    [[ -d "$1" && ! -L "$1" && "$(physical "$1")" = "$1" &&
       "$(/usr/bin/stat -f '%u:%Lp' "$1")" = "$uid:700" ]]
}
private_file() {
    [[ -f "$1" && ! -L "$1" && "$(physical "${1%/*}")" = "${1%/*}" &&
       "$(/usr/bin/stat -f '%u:%Lp:%l' "$1")" = "$uid:600:1" ]]
}

[[ "$#" = 2 ]] || deny CONSENT
case "$1" in
    --download-only|--verify-only) operation="$1" ;;
    *) deny CONSENT ;;
esac
uid=$(/usr/bin/id -u) || deny IDENTITY
[[ "$uid" = 501 && "$(/usr/bin/id -ru)" = "$uid" ]] || deny IDENTITY
[[ "$(/usr/bin/uname -s)" = Darwin && "$(/usr/bin/uname -m)" = arm64 ]] || deny PLATFORM
while IFS= read -r name; do
    case "$name" in
        PATH|HOME|LC_ALL|PWD|OLDPWD|SHLVL|_) ;;
        __CF_USER_TEXT_ENCODING) [[ "$__CF_USER_TEXT_ENCODING" =~ ^0x[0-9a-fA-F]+:(0x)?[0-9a-fA-F]+:(0x)?[0-9a-fA-F]+$ ]] || deny AMBIENT ;;
        *) [[ -z "${!name:-}" ]] || deny AMBIENT ;;
    esac
done < <(compgen -e)
[[ "$PATH" = /usr/bin:/bin:/usr/sbin:/sbin ]] || deny PATH
control=$(physical "${BASH_SOURCE[0]%/*}/..") || deny CONTROL
[[ "$(pwd -P)" = "$control" ]] || deny CONTROL
root="$2"
[[ "$root" =~ ^/[a-zA-Z0-9_./-]+/mfg-local-m1\.[a-zA-Z0-9]+$ ]] || deny ROOT
private_dir "$root" && private_dir "$root/evidence" || deny ROOT
candidate="$root/evidence/inputs-candidate.tsv"
private_file "$candidate" && [[ "$(sha "$candidate")" = "$CANDIDATE_SHA" ]] || deny INPUT_CANDIDATE
/usr/bin/awk -F '\t' -v root="$root" -v uid="$uid" '
    $1=="ROOT" { r++; if(NF!=2 || $2!=root) exit 1 }
    $1=="UID" { u++; if(NF!=2 || $2!=uid) exit 1 }
    END { if(r!=1 || u!=1) exit 1 }
' "$candidate" || deny INPUT_DOMAIN
lock="$control/tools/local_mvp_wheels_cp314_arm64.sha256"
[[ -f "$lock" && ! -L "$lock" && "$(sha "$lock")" = "$LOCK_SHA" ]] || deny LOCK
# Parse the complete fixed lock before any network call.
declare -a names digests
i=0
while IFS= read -r line; do
    digest=${line%% *}
    file=${line#*  }
    [[ "$digest" =~ ^[0-9a-f]{64}$ && "$line" = "$digest  $file" &&
       "$file" =~ ^[a-z0-9_]+-[0-9][0-9.]*-(py3-none-any|cp314-cp314-macosx_11_0_arm64|cp311-abi3-macosx_11_0_arm64)\.whl$ ]] || deny LOCK_ENTRY
    for seen in "${names[@]:-}"; do
        [[ "$seen" != "$file" ]] || deny LOCK_DUPLICATE
    done
    names[$i]="$file"; digests[$i]="$digest"
    i=$((i+1))
done < "$lock"
[[ "$i" = "$COUNT" ]] || deny LOCK_COUNT
wheelhouse="$root/wheelhouse"
evidence="$root/wheel-acquisition"
# The 200 response and bounded payload are required; no automatic redirects.
get() {
    local url="$1" destination="$2" max_bytes="$3" response remaining
    remaining=$((ACQUISITION_BUDGET - (SECONDS - STARTED_SECONDS)))
    (( remaining > 0 )) || deny BUDGET
    if (( remaining > 60 )); then remaining=60; fi
    [[ ! -e "$destination" && ! -L "$destination" ]] || deny EXISTING_OUTPUT
    # Create a fresh private file with noclobber before the trusted OS curl
    # writes to it. This is the approved same-UID operator model, not an
    # adversarial race-proof filesystem sandbox.
    : > "$destination"
    private_file "$destination" || deny DOWNLOAD_FILE
    response=$(/usr/bin/curl -q --fail --silent --show-error --proto '=https' \
        --noproxy '*' --connect-timeout 10 --max-time "$remaining" --max-filesize "$max_bytes" \
        --output "$destination" --write-out '%{http_code}' "$url") || deny DOWNLOAD
    [[ "$response" = 200 ]] || deny HTTP_STATUS
    private_file "$destination" || deny DOWNLOAD_FILE
    local bytes
    bytes=$(/usr/bin/stat -f '%z' "$destination") || deny SIZE
    [[ "$bytes" =~ ^[1-9][0-9]*$ ]] && (( bytes <= max_bytes )) || deny SIZE
}
extract() {
    /usr/bin/plutil -extract "$1" raw -expect "$2" -o - "$3"
}
if [[ "$operation" = --download-only ]]; then
    [[ ! -e "$wheelhouse" && ! -L "$wheelhouse" && ! -e "$evidence" && ! -L "$evidence" ]] || deny ALREADY_ATTEMPTED
    /bin/mkdir -m 700 "$wheelhouse" "$evidence"
    printf 'ACQUISITION_STARTED_NO_AUTOMATIC_RETRY\n' > "$evidence/started"
    for ((i=0;i<COUNT;i++)); do
        file=${names[$i]}; digest=${digests[$i]}
        dist=${file%%-*}; rest=${file#*-}; version=${rest%%-*}
        project=${dist//_/-}
        meta="$evidence/$dist-$version.json"
        get "https://pypi.org/pypi/$project/$version/json" "$meta" 4194304
        [[ "$(extract info.version string "$meta")" = "$version" ]] || deny RELEASE_VERSION
        total=$(extract urls array "$meta") || deny RELEASE_METADATA
        [[ "$total" =~ ^[1-9][0-9]{0,3}$ ]] && (( total <= 1000 )) || deny RELEASE_METADATA
        found=0; url=
        for ((j=0;j<total;j++)); do
            name=$(extract "urls.$j.filename" string "$meta") || deny RELEASE_METADATA
            [[ "$name" = "$file" ]] || continue
            found=$((found+1))
            [[ "$(extract "urls.$j.digests.sha256" string "$meta")" = "$digest" &&
               "$(extract "urls.$j.packagetype" string "$meta")" = bdist_wheel &&
               "$(extract "urls.$j.yanked" bool "$meta")" = false ]] || deny RELEASE_IDENTITY
            url=$(extract "urls.$j.url" string "$meta") || deny RELEASE_URL
        done
        [[ "$found" = 1 && "$url" =~ ^https://files\.pythonhosted\.org/packages/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{60}/[a-zA-Z0-9_.-]+$ &&
           "${url##*/}" = "$file" ]] || deny RELEASE_URL
        get "$url" "$wheelhouse/$file" 67108864
        [[ "$(sha "$wheelhouse/$file")" = "$digest" ]] || deny ARCHIVE_HASH
        metadata_digest=$(sha "$meta") || deny RELEASE_METADATA
        printf '%s\t%s\t%s\t%s\n' "$file" "$digest" "$url" "$metadata_digest" >> "$evidence/sources.tsv"
    done
fi
private_dir "$wheelhouse" && private_dir "$evidence" || deny WHEELHOUSE
shopt -s nullglob dotglob
actual=("$wheelhouse"/*)
[[ "${#actual[@]}" = "$COUNT" ]] || deny FILE_SET
for ((i=0;i<COUNT;i++)); do
    file=${names[$i]}
    private_file "$wheelhouse/$file" || deny ARCHIVE_FILE
    [[ "$(sha "$wheelhouse/$file")" = "${digests[$i]}" ]] || deny ARCHIVE_HASH
done
[[ "$(sha "$lock")" = "$LOCK_SHA" && "$(sha "$candidate")" = "$CANDIDATE_SHA" ]] || deny INPUT_DRIFT
printf 'WHEEL_FILES=%s\nWHEEL_LOCK_SHA256=%s\n' "$COUNT" "$LOCK_SHA"
if [[ "$operation" = --download-only ]]; then
    private_file "$evidence/sources.tsv" || deny SOURCE_INDEX
    [[ "$(/usr/bin/awk 'END {print NR}' "$evidence/sources.tsv")" = "$COUNT" ]] || deny SOURCE_INDEX
    source_digest=$(sha "$evidence/sources.tsv") || deny SOURCE_INDEX
    printf 'WHEEL_SOURCE_INDEX_SHA256=%s\n' "$source_digest"
else
    printf '%s\n' 'WHEEL_SOURCE_INDEX=NOT_REVERIFIED'
fi
printf '%s\n' 'INSTALL=NOT_RUN' 'NATIVE=NOT_RUN' 'STATUS=WHEELHOUSE_BYTES_VERIFIED_NOT_QUALIFIED'
