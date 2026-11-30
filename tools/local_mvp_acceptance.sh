#!/bin/bash
# LOCAL rev1.1 M1 candidate. Never import product code before qualification.
set -eu
# Nonsecret metadata discovery only, requiring separate local consent.
# No candidate tool execution, installation, network probe or qualification.
if [ "${1:-}" = "--preflight" ]; then
    if [ "$#" -ne 2 ] || [ "$2" != "--confirm-metadata-only" ]; then
        printf '%s\n' 'BLOCKED: explicit metadata-only consent required.' >&2
        exit 78
    fi
    set -o pipefail
    platform=$(/usr/bin/uname -s)
    arch=$(/usr/bin/uname -m)
    if [ "$platform" != Darwin ] || [ "$arch" != arm64 ]; then
        printf 'PLATFORM=%s\nARCH=%s\nSTATUS=BLOCKED_UNSUPPORTED_PLATFORM\n' "$platform" "$arch"
        exit 78
    fi
    uid=$(/usr/bin/id -u)
    groups=$(/usr/bin/id -Gn)
    case " $groups " in
        *" admin "*|*" wheel "*) account=ADMIN_OR_PRIVILEGED ;;
        *) account=NONADMIN_CANDIDATE ;;
    esac
    if [ "$uid" -eq 0 ]; then account=ADMIN_OR_PRIVILEGED; fi
    printf '%s\n' 'EVIDENCE=LOCAL_METADATA_CANDIDATE_ONLY'
    printf 'PLATFORM=%s\nARCH=%s\nUID=%s\nACCOUNT=%s\n' "$platform" "$arch" "$uid" "$account"
    os_version=$(/usr/bin/sw_vers -productVersion)
    os_build=$(/usr/bin/sw_vers -buildVersion)
    cpu=$(/usr/sbin/sysctl -n hw.ncpu)
    memory=$(/usr/sbin/sysctl -n hw.memsize)
    printf 'MACOS_VERSION=%s\nMACOS_BUILD=%s\nCPU_COUNT=%s\nMEMORY_BYTES=%s\n' "$os_version" "$os_build" "$cpu" "$memory"
    printf 'CHECKOUT_DIRECTORY=%q\n' "$(pwd -P)"
    /bin/df -Pk . | /usr/bin/awk 'NR==2 {print "AVAILABLE_KIB=" $4}'
    missing=0
    for name in python3 pipenv go; do
        candidate=$(type -P "$name" || true)
        case "$candidate" in
            /*)
                if [ -f "$candidate" ] && [ -x "$candidate" ]; then
                    printf 'TOOL_CANDIDATE_%s=%q\n' "$name" "$candidate"
                else
                    printf 'TOOL_CANDIDATE_%s=UNAVAILABLE\n' "$name"
                    missing=1
                fi ;;
            *)
                printf 'TOOL_CANDIDATE_%s=UNAVAILABLE\n' "$name"
                missing=1 ;;
        esac
    done
    # Report only presence, not names/values of secrets or arbitrary env.
    selectors=0
    while IFS= read -r name; do
        case "$name" in
            PYTHON*|PIPENV*|PIP_*|VIRTUAL_ENV|WORKON_HOME|GOFLAGS|GOROOT|GOWORK|GOENV|GOPATH|GOMODCACHE|GOCACHE*|GOTOOLCHAIN|GOTMPDIR|GOPROXY|GOSUMDB|GO111MODULE|LD_*|DYLD_*|BASH_ENV|ENV|SSH_AUTH_SOCK|HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|http_proxy|https_proxy|all_proxy|GIT_CONFIG*|GIT_DIR|GIT_WORK_TREE)
                if [ -n "${!name:-}" ]; then selectors=1; fi ;;
        esac
    done < <(compgen -e)
    printf 'AMBIENT_SELECTOR_PRESENT=%s\n' "$selectors"
    printf '%s\n' 'TOOL_VERSIONS=NOT_EXECUTED' 'TOOL_HASHES=NOT_ATTESTED' 'DEDICATED_DOMAIN=NOT_ATTESTED' 'NATIVE=NOT_RUN'
    if [ "$account" != NONADMIN_CANDIDATE ] || [ "$missing" -ne 0 ] || [ "$selectors" -ne 0 ]; then
        printf '%s\n' 'STATUS=BLOCKED_METADATA_REQUIREMENTS'
        exit 78
    fi
    printf '%s\n' 'STATUS=METADATA_COLLECTED_NOT_QUALIFIED'
    exit 0
fi
if [ "$#" -gt 1 ]; then
    printf '%s\n' 'INVALID_ARGUMENT' >&2
    exit 64
fi
case "${1:---run}" in
    --help|--plan)
        printf '%s\n' \
          'LOCAL-TRUSTED-MVP-ACCEPTANCE-V1 rev1.1' \
          'Product Head: 6b984e5a7ffb6dc80c96bb33841465503ad6b584' \
          'Design Blob: 3aabbb1488c8d2aa5d0e7d2e19b579d63388dfd0' \
          'SIX: Python pytest/compileall, Pipenv pytest, Go test/vet/build x Direct/REST/official MCP = 18' \
          'MIXED: one real S1 plus independent local File/Git and historical UNKNOWN denial' \
          'Budget: preflight 15m, SIX 45m, MIXED 20m; no install, retry or force kill' \
          'STATUS: M1_CANDIDATE / NOT_QUALIFIED / NATIVE_NOT_RUN' \
          'Metadata only (separate consent): bash tools/local_mvp_acceptance.sh --preflight --confirm-metadata-only' \
          'The final native entrypoint needs the separately approved actual host, inputs and one-run control.'
        ;;
    --run)
        printf '%s\n' 'BLOCKED: LOCAL_NATIVE_NOT_AUTHORIZED; M1 first-foreign admission is not activated.' >&2
        exit 78
        ;;
    *)
        printf '%s\n' 'Usage: bash tools/local_mvp_acceptance.sh [--plan|--help|--run|--preflight --confirm-metadata-only]' >&2
        exit 64
        ;;
esac
