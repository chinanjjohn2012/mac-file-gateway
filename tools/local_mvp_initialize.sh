#!/bin/bash
# Reviewed LOCAL-M1 preparation bootstrap candidate. No grant is shipped.
# Before invoking candidate Python: approved exact grant, physical inputs,
# file set + bytes, selected supplemental sources, durable consume.
# The separate external reviews must establish coverage and grant provenance;
# comparing a local grant hash is not a signature or a native admission.
set -euo pipefail
umask 077
set -C
export LC_ALL=C
unset CDPATH
BASE=/opt/homebrew/Cellar/python@3.14/3.14.7/Frameworks/Python.framework/Versions/3.14
PIPENV_ROOT=/opt/homebrew/Cellar/pipenv/2026.7.1/libexec
CA_FILE=/opt/homebrew/etc/ca-certificates/cert.pem
CA_SHA=2907fa07d144ade2c5afb3abaad65610ff9e88e31bb576bcb0b09ebff3b8295a
INPUT_SHA=8d8d9c53159335a4ffa88d4212b02c301cd23cc7b7f6e39eeeb80f4161688cdc
WHEEL_SHA=dc69c1a55949deb977175db56c7d1758c9d6d5b69167d79ac7a510cddd09364a
SOURCES_SHA=7dfc31384b0522545974539003669f5680533e0bcec07a6f0d74446efc5e0846
STARTED=$SECONDS

deny() { printf 'STATUS=BLOCKED_INITIALIZE_%s\nNATIVE=NOT_RUN\n' "$1" >&2; exit 78; }
sha() {
    local value
    value=$(/usr/bin/shasum -a 256 "$1") || return 1
    value=${value%% *}
    [[ "$value" =~ ^[0-9a-f]{64}$ ]] || return 1
    printf '%s\n' "$value"
}
stream_sha() {
    local value
    value=$(/usr/bin/shasum -a 256) || return 1
    value=${value%% *}
    [[ "$value" =~ ^[0-9a-f]{64}$ ]] || return 1
    printf '%s\n' "$value"
}
physical() { (cd -P -- "$1" && pwd -P); }
private_dir() {
    [[ -d "$1" && ! -L "$1" && "$(physical "$1")" = "$1" &&
       "$(/usr/bin/stat -f '%u:%Lp' "$1")" = "$uid:700" ]]
}
plain_file() {
    [[ -f "$1" && ! -L "$1" && "$(physical "${1%/*}")" = "${1%/*}" ]]
}
private_file() {
    plain_file "$1" && [[ "$(/usr/bin/stat -f '%u:%Lp:%l' "$1")" = "$uid:600:1" ]]
}
match_file() { plain_file "$1" && [[ "$2" =~ ^[0-9a-f]{64}$ && "$(sha "$1")" = "$2" ]]; }
bounded() {
    [[ "$(/bin/date +%s)" -lt "$expires" && $((SECONDS - STARTED)) -lt 900 ]] || deny EXPIRED_OR_BUDGET
}
field() { /usr/bin/plutil -extract "$1" raw -expect "$2" -o - "$grant"; }

[[ "$#" = 3 && "$1" = --initialize-reviewed-preparation && "$3" =~ ^[0-9a-f]{64}$ ]] || deny CONSENT
uid=$(/usr/bin/id -u) || deny IDENTITY
[[ "$uid" = 501 && "$(/usr/bin/id -ru)" = "$uid" ]] || deny IDENTITY
[[ "$(/usr/bin/uname -s)" = Darwin && "$(/usr/bin/uname -m)" = arm64 ]] || deny PLATFORM
[[ "$(/usr/bin/sw_vers -productVersion)" = 26.6.2 && "$(/usr/bin/sw_vers -buildVersion)" = 25G83 ]] || deny OS_DRIFT
names=$(compgen -e) || deny ENVIRONMENT
while IFS= read -r key; do
    case "$key" in
        PATH|HOME|LC_ALL|PWD|OLDPWD|SHLVL|_) ;;
        __CF_USER_TEXT_ENCODING) [[ "$__CF_USER_TEXT_ENCODING" =~ ^0x[0-9a-fA-F]+:(0x)?[0-9a-fA-F]+:(0x)?[0-9a-fA-F]+$ ]] || deny AMBIENT ;;
        *) [[ -z "${!key:-}" ]] || deny AMBIENT ;;
    esac
done <<< "$names"
[[ "$PATH" = /usr/bin:/bin:/usr/sbin:/sbin ]] || deny PATH
root="$2"; approval_sha="$3"
[[ "$root" =~ ^/[a-zA-Z0-9_./-]+/mfg-local-m1\.[a-zA-Z0-9]+$ ]] || deny ROOT
private_dir "$root" && private_dir "$root/evidence" && private_dir "$root/events" || deny ROOT
control=$(physical "${BASH_SOURCE[0]%/*}/..") || deny CONTROL
[[ "$(pwd -P)" = "$control" && "$root" != "$control" && "$root" != "$control/"* &&
   "$control" != "$root/"* ]] || deny CONTROL
candidate="$root/evidence/inputs-candidate.tsv"
private_file "$candidate" && match_file "$candidate" "$INPUT_SHA" || deny CANDIDATE
/usr/bin/awk -F '\t' -v root="$root" -v control="$control" -v uid="$uid" '
 $1=="ROOT"{r++; if(NF!=2 || $2!=root) exit 1}
 $1=="CONTROL_DIRECTORY"{c++; if(NF!=2 || $2!=control) exit 1}
 $1=="UID"{u++; if(NF!=2 || $2!=uid) exit 1}
 END{if(r!=1 || c!=1 || u!=1) exit 1}
' "$candidate" || deny DOMAIN
# A separately reviewed grant and its exact locks are versioned by the
# externally supplied approval digest. No fallback to old staged grants.
bundle_parent="$root/evidence/initialization-grants"
bundle="$bundle_parent/$approval_sha"
private_dir "$bundle_parent" && private_dir "$bundle" || deny APPROVAL
grant="$bundle/initialize-approval.json"
private_file "$grant" && match_file "$grant" "$approval_sha" || deny APPROVAL
[[ "$(field scope string)" = LOCAL_M1_PRIVATE_OFFLINE_INITIALIZATION &&
   "$(field root string)" = "$root" && "$(field control string)" = "$control" &&
   "$(field uid integer)" = "$uid" && "$(field attempt integer)" = 1 &&
   "$(field design string)" = 5c405c77e49d96ca778dcebea1831e1a2eda9011 &&
   "$(field parent string)" = 3aabbb1488c8d2aa5d0e7d2e19b579d63388dfd0 &&
   "$(field design_sha256 string)" = 91e7c782dcce65ad1db7c4af7758338da6f18ce4af450263b83fb2d530de7d90 &&
   "$(field parent_sha256 string)" = 513b2d23614f2474eae902a3cf2f08497baeb944eafaa3d230f7c4086ac69c85 &&
   "$(field product_head string)" = 6b984e5a7ffb6dc80c96bb33841465503ad6b584 &&
   "$(field product_tree string)" = bcd0340ac4903012c8f6caa5026954342142e3c8 &&
   "$(field input_candidate_sha256 string)" = "$INPUT_SHA" &&
   "$(field wheel_lock_sha256 string)" = "$WHEEL_SHA" &&
   "$(field source_index_sha256 string)" = "$SOURCES_SHA" ]] || deny APPROVAL_SCOPE
expires=$(field expires_epoch integer) || deny EXPIRY
budget=$(field budget_seconds integer) || deny BUDGET
[[ "$expires" =~ ^[1-9][0-9]{9}$ && "$budget" =~ ^[1-9][0-9]{0,3}$ && "$budget" -le 1800 ]] || deny EXPIRY
bounded
run_id=$(field run_id string) || deny RUN_ID
[[ "$run_id" =~ ^[a-zA-Z0-9_-]{12,80}$ ]] || deny RUN_ID
for ref in owner_approval standards_review spec_review; do
    value=$(field "$ref" string) || deny REVIEW_REFERENCE
    [[ "$value" =~ ^https://github\.com/chinanjjohn2012/mac-file-gateway/pull/122\#(issuecomment|pullrequestreview)-[0-9]+$ ]] || deny REVIEW_REFERENCE
done
[[ "$(field standards_review string)" != "$(field spec_review string)" ]] || deny REVIEW_REFERENCE
host=$(/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice |
       /usr/bin/awk -F '"' '/"IOPlatformUUID"/ {n++; v=$4} END{if(n!=1 || v=="") exit 1; print v}' |
       stream_sha) || deny HOST
[[ "$host" = "$(field host_sha256 string)" ]] || deny HOST
head=$(field control_head string) || deny CONTROL
tree=$(field control_tree string) || deny CONTROL
manifest_sha=$(field control_manifest_sha256 string) || deny CONTROL
[[ "$head" =~ ^[0-9a-f]{40}$ && "$tree" =~ ^[0-9a-f]{40}$ ]] || deny CONTROL
# Verify actual tracked bytes and exact source set without starting Git or
# candidate Python. A detached HEAD file is checked here; the qualified
# Git invocation in the controller verifies the actual tree/index as well.
[[ -d "$control/.git" && ! -L "$control/.git" ]] || deny CONTROL_GIT
plain_file "$control/.git/HEAD" && [[ "$(/bin/cat "$control/.git/HEAD")" = "$head" ]] || deny CONTROL_HEAD
manifest="$control/MANIFEST.sha256"
match_file "$manifest" "$manifest_sha" || deny CONTROL_MANIFEST
count=0
while IFS= read -r line; do
    hash=${line%% *}; rel=${line#*  ./}
    [[ "$line" = "$hash  ./$rel" && "$rel" =~ ^[a-zA-Z0-9._/-]+$ &&
       "$rel" != /* && "/$rel/" != *"/../"* && "/$rel/" != *"/./"* &&
       "/$rel/" != *"//"* ]] || deny MANIFEST_ENTRY
    match_file "$control/$rel" "$hash" || deny CONTROL_SOURCE
    if [[ "$rel" = tools/g05_ci_admission.py ]]; then
        [[ -x "$control/$rel" ]] || deny CONTROL_MODE
    else
        [[ ! -x "$control/$rel" ]] || deny CONTROL_MODE
    fi
    count=$((count+1))
done < "$manifest"
[[ "$count" = "$(field control_manifest_rows integer)" && "$count" -gt 472 ]] || deny CONTROL_COUNT
expected=$({ /usr/bin/awk '{sub(/^[0-9a-f]+  /,"");print}' "$manifest"; printf './MANIFEST.sha256\n'; } |
            /usr/bin/sort | stream_sha) || deny CONTROL_SET
actual=$(cd "$control" && /usr/bin/find -P . -path './.git' -prune -o -type f -print |
         /usr/bin/sort | stream_sha) || deny CONTROL_SET
[[ "$actual" = "$expected" ]] || deny CONTROL_SET
special=$(cd "$control" && /usr/bin/find -P . -path './.git' -prune -o ! -type d ! -type f -print) || deny CONTROL_SET
[[ -z "$special" ]] || deny CONTROL_SET
bounded
# Recheck the two installation identities and exact original tool inventories.
match_file "$BASE/bin/python3.14" 87d4df53fd91304be5bac391fb204643c36b7df2023c04a0953bcbc7d4fdf634 || deny PYTHON
match_file "$BASE/Python" b112695af23f5e46d84a7c4ef6057603b70b94aacc32e9d548808c2875759d47 || deny FRAMEWORK
match_file "$PIPENV_ROOT/bin/pipenv" 5e30c5f6fb6d3901b382443d8af985cd1aef7493e05874792cb36ae577c57780 || deny PIPENV
inventory() {
    local label="$1" path="$2" file_sha="$3" link_sha="$4" now links other
    local files_path="${5:-$root/evidence/$label.sha256}"
    private_file "$files_path" &&
      match_file "$files_path" "$file_sha" &&
      private_file "$root/evidence/$label.links" &&
      match_file "$root/evidence/$label.links" "$link_sha" || deny INVENTORY
    now=$(/usr/bin/find -P "$path" -type f -exec /usr/bin/shasum -a 256 {} + | /usr/bin/sort | stream_sha) || deny INVENTORY
    links=$(/usr/bin/find -P "$path" -type l -print | /usr/bin/sort | stream_sha) || deny INVENTORY
    other=$(/usr/bin/find -P "$path" ! -type f ! -type d ! -type l -print) || deny INVENTORY
    [[ "$now" = "$file_sha" && "$links" = "$link_sha" && -z "$other" ]] || deny TOOL_DRIFT
}
# The original full inventory is immutable. Only a separately approved
# exact additive manifest of standard cache files is eligible, never an
# automatically computed live baseline. All original files remain fixed.
stdlib_baseline="$root/evidence/cpython_stdlib.sha256"
stdlib_current="$bundle/cpython_stdlib.sha256"
stdlib_sha=$(field cpython_stdlib_sha256 string) || deny INVENTORY_EXTENSION
private_file "$stdlib_baseline" &&
    match_file "$stdlib_baseline" 345297502ac3320c6d2e5262348a78634bc2ef02a0fa83c57e065cfd68fb0f24 &&
    private_file "$stdlib_current" && match_file "$stdlib_current" "$stdlib_sha" ||
    deny INVENTORY_EXTENSION
/usr/bin/awk '
    FNR==NR {old[substr($0,67)]=substr($0,1,64); n++; next}
    {
        h=substr($0,1,64); p=substr($0,67)
        if(length(h)!=64 || h ~ /[^0-9a-f]/ || substr($0,65,2)!="  " || p=="" || seen[p]++) exit 1
        if(p in old) {if(h!=old[p]) exit 1; retained++}
        else {
            if(p !~ /\/__pycache__\/[A-Za-z_][A-Za-z0-9_]*\.cpython-314\.pyc$/) exit 1
            src=p; sub(/\/__pycache__\//,"/",src); sub(/\.cpython-314\.pyc$/,".py",src)
            if(!(src in old)) exit 1
        }
    }
    END {if(n==0 || retained!=n) exit 1}
' "$stdlib_baseline" "$stdlib_current" || deny INVENTORY_EXTENSION
inventory cpython_stdlib "$BASE/lib/python3.14" "$stdlib_sha" cb6510452a78b7f589cb3a1b04265002e460971c8293683b2603819e53d8d27e "$stdlib_current"
inventory pipenv_libexec "$PIPENV_ROOT" d648d73b5185c0244b5414854e8ec9267d51baac53e39b08fb55d55a1d87a329 5662ff9536d98ad21ebe89a5190b1367b3fa07bd6b890763f5a810b04eff037d
bounded
# Additional selected loader/site/Git inputs must come from an actual
# independent qualification decision, not generated guesses. Restrict paths
# to the approved installation roots; no scan of HOME or arbitrary projects.
source_path() {
    [[ "$1" = /* && "$1" != *$'\n'* && "$1" != *$'\t'* &&
       "$1" != *"/../"* && "$1" != *"/./"* && "$1" != *"//"* ]] || return 1
    case "$1" in
        /opt/homebrew/Cellar/*|/opt/homebrew/opt/*|/opt/homebrew/lib/python3.14/site-packages|/opt/homebrew/lib/python3.14/site-packages/*|/Library/Python/3.14/site-packages|/Library/Python/3.14/site-packages/*|/Library/Developer/CommandLineTools/usr/*|/Applications/Xcode.app/Contents/Developer/usr/*) return 0 ;;
        *) return 1 ;;
    esac
}
selected="$bundle/initialize-selected.sha256"
links="$bundle/initialize-selected.links"
private_file "$selected" && match_file "$selected" "$(field selected_sha256 string)" || deny SELECTED_LOCK
private_file "$links" && match_file "$links" "$(field selected_links_sha256 string)" || deny SELECTED_LINKS
git=$(field git_executable string) || deny GIT
git_exec=$(field git_exec_path string) || deny GIT
source_path "$git" && source_path "$git_exec" &&
  [[ "${git##*/}" = git && -x "$git" && -d "$git_exec" && "$(physical "$git_exec")" = "$git_exec" ]] || deny GIT
git_seen=0; files=0
while IFS= read -r line; do
    hash=${line%% *}; path=${line#*  }
    [[ "$line" = "$hash  $path" ]] || deny SELECTED_FILE
    if [[ "$path" = "$CA_FILE" ]]; then
        [[ "$hash" = "$CA_SHA" ]] || deny CA_IDENTITY
    else
        source_path "$path" || deny SELECTED_FILE
    fi
    match_file "$path" "$hash" || deny SELECTED_FILE
    if [[ "$path" = "$git" ]]; then git_seen=$((git_seen+1)); fi
    files=$((files+1))
done < "$selected"
[[ "$git_seen" = 1 && "$files" -gt 0 ]] || deny GIT_SELECTED
# The actual supplemental CA is a single pinned regular data file, not
# permission to select other files from /opt/homebrew/etc.
/usr/bin/grep -Fxq "$CA_SHA  $CA_FILE" "$selected" || deny CA_SELECTED
resolve_file() { /usr/bin/perl -MCwd=realpath -e 'my $p=realpath($ARGV[0]); defined($p) && -f $p or exit 1; print $p' "$1"; }
[[ "$(resolve_file "$PIPENV_ROOT/bin/python")" = "$BASE/bin/python3.14" ]] || deny PIPENV_INTERPRETER
for alias in /opt/homebrew/lib/python3.14/site-packages/certifi/cacert.pem \
             /opt/homebrew/Cellar/certifi/2026.7.22/lib/python3.14/site-packages/certifi/cacert.pem; do
    [[ "$(resolve_file "$alias")" = "$CA_FILE" ]] || deny CA_ALIAS
done
/usr/bin/awk '{p=substr($0,67); if(seen[p]++) exit 1}' "$selected" || deny SELECTED_DUPLICATE
while IFS=$'\t' read -r path target extra; do
    source_path "$path" && [[ -L "$path" && -n "$target" && -z "$extra" &&
        "$(/usr/bin/readlink "$path")" = "$target" ]] || deny LINK_DRIFT
    /usr/bin/awk -F '\t' -v p="$path" '$1==p{n++} END{exit n!=1}' "$links" || deny LINK_DUPLICATE
done < "$links"
for list in cpython_stdlib pipenv_libexec; do
    while IFS= read -r path; do
        /usr/bin/awk -F '\t' -v p="$path" '$1==p {n++} END{exit n!=1}' "$links" || deny LINK_COVERAGE
    done < "$root/evidence/$list.links"
done
# The independently qualified selection must account for known startup
# directory presence/absence. Do not claim all dynamic inputs are known.
absent="$bundle/initialize-selected.absent"
private_file "$absent" && match_file "$absent" "$(field selected_absent_sha256 string)" || deny ABSENT_LOCK
while IFS= read -r path; do
    source_path "$path" && [[ ! -e "$path" && ! -L "$path" ]] || deny ABSENT_DRIFT
done < "$absent"
dirs="$bundle/initialize-selected.dirs"
private_file "$dirs" && match_file "$dirs" "$(field selected_dirs_sha256 string)" || deny DIRECTORY_LOCK
while IFS=$'\t' read -r path resolved hash extra; do
    source_path "$path" && source_path "$resolved" &&
      [[ -d "$path" && "$(physical "$path")" = "$resolved" &&
         "$hash" =~ ^[0-9a-f]{64}$ && -z "$extra" ]] || deny DIRECTORY_DRIFT
    actual=$(/usr/bin/find -H "$path" -mindepth 1 -maxdepth 1 -print |
             /usr/bin/sort | stream_sha) || deny DIRECTORY_DRIFT
    [[ "$actual" = "$hash" ]] || deny DIRECTORY_SET
    /usr/bin/awk -F '\t' -v p="$path" '$1==p{n++} END{exit n!=1}' "$dirs" || deny DIRECTORY_DUPLICATE
    # All active top-level startup hooks in these reviewed external sites
    # must themselves be selected and hash-pinned. No recursion into HOME.
    for f in "$resolved"/*.pth "$resolved"/sitecustomize.py "$resolved"/usercustomize.py; do
        [[ -e "$f" || -L "$f" ]] || continue
        plain_file "$f" || deny STARTUP_HOOK
        /usr/bin/awk -v p="$f" 'substr($0,67)==p{n++} END{exit n!=1}' "$selected" || deny STARTUP_HOOK
    done
done < "$dirs"
# Known paths from the observed Homebrew sitecustomize and Pipenv .pth
# must be accounted for as present or absent; reviewers must assess any
# other necessary loader/import sources before approving the exact grant.
for path in /opt/homebrew/lib/python3.14/site-packages \
            /Library/Python/3.14/site-packages \
            /opt/homebrew/opt/certifi/lib/python3.14/site-packages \
            /opt/homebrew/opt/python-tk@3.14/libexec \
            /opt/homebrew/opt/python-gdbm@3.14/libexec "$git_exec"; do
    if [[ -d "$path" ]]; then
        /usr/bin/awk -F '\t' -v p="$path" '$1==p{n++} END{exit n!=1}' "$dirs" || deny DIRECTORY_COVERAGE
    else
        /usr/bin/grep -Fxq "$path" "$absent" || deny DIRECTORY_COVERAGE
    fi
done
for path in "$BASE/lib/python314.zip" "$BASE/bin/python._pth" "$BASE/bin/python3.14._pth" \
            "$BASE/bin/pyvenv.cfg" "$BASE/pyvenv.cfg"; do
    if [[ -e "$path" || -L "$path" ]]; then
        deny UNEXPECTED_BOOTSTRAP_REDIRECT
    fi
    /usr/bin/grep -Fxq "$path" "$absent" || deny BOOTSTRAP_ABSENCE_COVERAGE
done
bounded
# Verify the exact acquired archive set and input evidence, not a re-download.
lock="$control/tools/local_mvp_wheels_cp314_arm64.sha256"
match_file "$lock" "$WHEEL_SHA" && private_dir "$root/wheelhouse" &&
 private_file "$root/wheel-acquisition/sources.tsv" &&
 match_file "$root/wheel-acquisition/sources.tsv" "$SOURCES_SHA" || deny WHEEL_INPUT
shopt -s nullglob dotglob
actual=("$root/wheelhouse"/*)
[[ "${#actual[@]}" = 37 ]] || deny WHEEL_SET
count=0
while IFS= read -r line; do
    hash=${line%% *}; name=${line#*  }
    [[ "$line" = "$hash  $name" && "$name" =~ ^[a-zA-Z0-9_.-]+\.whl$ ]] &&
      private_file "$root/wheelhouse/$name" && match_file "$root/wheelhouse/$name" "$hash" || deny WHEEL_DRIFT
    count=$((count+1))
done < "$lock"
[[ "$count" = 37 ]] || deny WHEEL_SET
# The exact derived recovery fixture inventory is fixed before execution.
fixtures="$root/evidence/fixtures.sha256"
private_file "$fixtures" && match_file "$fixtures" cfd5b97a614d8f60a21ad6c94e7fbbce2fc3e6b0312718ccad51f0ff7a45e5e1 || deny FIXTURES
actual=$(/usr/bin/find -P "$root/fixtures" -type f -exec /usr/bin/shasum -a 256 {} + | /usr/bin/sort | stream_sha) || deny FIXTURES
special=$(/usr/bin/find -P "$root/fixtures" ! -type f ! -type d -print) || deny FIXTURES
[[ "$actual" = cfd5b97a614d8f60a21ad6c94e7fbbce2fc3e6b0312718ccad51f0ff7a45e5e1 && -z "$special" ]] || deny FIXTURES
bounded
match_file "$grant" "$approval_sha" || deny APPROVAL_DRIFT
# Atomic exclusive event consumption. Keep it even on a later refusal.
event="$root/events/dependency-initialize"
[[ ! -e "$event" && ! -L "$event" ]] || deny ALREADY_CONSUMED
/bin/mkdir -m 700 "$event" || deny ALREADY_CONSUMED
printf '%s\n' "$approval_sha" > "$event/consumed"
# Bind the one live shell-to-controller continuation. Only a digest and the
# exec PID persist; the random token is inherited through an anonymous pipe.
# No token in argv, environment or on-disk receipts.
token=$(/usr/bin/perl -e 'open(my $f,"<","/dev/urandom") or exit 1; binmode($f); read($f,my $s,32)==32 or exit 1; print unpack("H*",$s)') || deny CONTINUATION_RANDOM
[[ "$token" =~ ^[0-9a-f]{64}$ ]] || deny CONTINUATION_RANDOM
token_sha=$(printf '%s\n' "$token" | stream_sha) || deny CONTINUATION_HASH
printf '%s\n%s\n' "$$" "$token_sha" > "$event/continuation"
/usr/bin/perl -MIO::Handle -e '
 for my $path (@ARGV) {
   open(my $f, "<", $path) or die "event open\n";
   $f->sync or die "event sync\n";
   close($f) or die "event close\n";
 }
' "$event/consumed" "$event/continuation" "$event" "$root/events" || deny CONSUME_DURABILITY
bounded
[[ ! -e "$event/revoked" && ! -L "$event/revoked" ]] || deny REVOKED
printf '%s\n' 'PREPARATION_EVENT_CONSUMED' 'NATIVE=NOT_RUN'
# Hand over the token only to this exec replacement. A stale event cannot
# recreate the anonymous pipe. Failure leaves the consumed state untouched.
exec 9< <(printf '%s\n' "$token") || deny CONTINUATION_PIPE
unset token token_sha
# A qualified base interpreter is deliberately started without site here.
# The following candidate is not a product native entrypoint.
exec "$BASE/bin/python3.14" -I -S -B "$control/tools/local_mvp_initialize.py" \
    --from-reviewed-bootstrap "$root" "$control" "$approval_sha"
