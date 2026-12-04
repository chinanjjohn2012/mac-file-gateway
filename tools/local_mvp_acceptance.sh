#!/bin/bash
# LOCAL rev1.2 M1 candidate. Never import product code before qualification.
set -eu
# Nonsecret metadata discovery only, requiring separate local consent.
# No candidate tool execution, installation, network probe or qualification.
if [ "${1:-}" = "--preflight" ]; then
    if [ "$#" -ne 2 ] || [ "$2" != "--confirm-metadata-only" ]; then
        printf '%s\n' 'BLOCKED: explicit metadata-only consent required.' >&2
        exit 78
    fi
    set -o pipefail
    metadata_probe_failed() {
        printf '%s\n' 'STATUS=BLOCKED_METADATA_PROBE' 'NATIVE=NOT_RUN'
        exit 78
    }
    decimal() {
        case "$1" in ''|*[!0-9]*|0[0-9]*) return 1 ;; esac
        return 0
    }
    platform=$(/usr/bin/uname -s) || metadata_probe_failed
    arch=$(/usr/bin/uname -m) || metadata_probe_failed
    [ -n "$platform" ] && [ -n "$arch" ] || metadata_probe_failed
    if [ "$platform" != Darwin ] || [ "$arch" != arm64 ]; then
        printf 'PLATFORM=%s\nARCH=%s\nSTATUS=BLOCKED_UNSUPPORTED_PLATFORM\n' "$platform" "$arch"
        exit 78
    fi
    uid=$(/usr/bin/id -ru) || metadata_probe_failed
    effective_uid=$(/usr/bin/id -u) || metadata_probe_failed
    groups=$(/usr/bin/id -Gn) || metadata_probe_failed
    decimal "$uid" && decimal "$effective_uid" && [ -n "$groups" ] || metadata_probe_failed
    case " $groups " in
        *" admin "*|*" wheel "*) account=ADMIN_NONROOT_CANDIDATE ;;
        *) account=NONADMIN_CANDIDATE ;;
    esac
    if [ "$uid" = 0 ] || [ "$effective_uid" = 0 ]; then
        account=ROOT_INELIGIBLE
    elif [ "$uid" != "$effective_uid" ]; then
        account=UID_MISMATCH_INELIGIBLE
    fi
    elevation=0
    if [ -n "${SUDO_UID:-}" ] || [ -n "${SUDO_GID:-}" ] || [ -n "${SUDO_USER:-}" ] || [ -n "${SUDO_COMMAND:-}" ]; then
        elevation=1
    fi
    printf '%s\n' 'EVIDENCE=LOCAL_METADATA_CANDIDATE_ONLY'
    printf 'PLATFORM=%s\nARCH=%s\nUID=%s\nEFFECTIVE_UID=%s\nACCOUNT=%s\n' "$platform" "$arch" "$uid" "$effective_uid" "$account"
    printf 'ELEVATION_MARKER_PRESENT=%s\n' "$elevation"
    # Admin membership alone is no longer a refusal. This is not privilege
    # attestation, actual identity authorization, or a first-foreign guard.
    if [ "$uid" = 0 ] || [ "$effective_uid" = 0 ] || [ "$uid" != "$effective_uid" ] || [ "$elevation" -ne 0 ]; then
        printf '%s\n' 'STATUS=BLOCKED_METADATA_REQUIREMENTS' 'NATIVE=NOT_RUN'
        exit 78
    fi
    os_version=$(/usr/bin/sw_vers -productVersion) || metadata_probe_failed
    os_build=$(/usr/bin/sw_vers -buildVersion) || metadata_probe_failed
    cpu=$(/usr/sbin/sysctl -n hw.ncpu) || metadata_probe_failed
    memory=$(/usr/sbin/sysctl -n hw.memsize) || metadata_probe_failed
    checkout=$(pwd -P) || metadata_probe_failed
    available=$(/bin/df -Pk . | /usr/bin/awk 'NR==2 {print $4}') || metadata_probe_failed
    [ -n "$os_version" ] && [ -n "$os_build" ] && [ -n "$checkout" ] &&
        decimal "$cpu" && [ "$cpu" != 0 ] && decimal "$memory" && [ "$memory" != 0 ] &&
        decimal "$available" || metadata_probe_failed
    printf 'MACOS_VERSION=%s\nMACOS_BUILD=%s\nCPU_COUNT=%s\nMEMORY_BYTES=%s\n' "$os_version" "$os_build" "$cpu" "$memory"
    printf 'CHECKOUT_DIRECTORY=%q\nAVAILABLE_KIB=%s\n' "$checkout" "$available"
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
    if [ "$missing" -ne 0 ] || [ "$selectors" -ne 0 ]; then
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
          'LOCAL-TRUSTED-MVP-ACCEPTANCE-V1 rev1.2' \
          'Product Head: 6b984e5a7ffb6dc80c96bb33841465503ad6b584' \
          'Design Amendment Blob: 5c405c77e49d96ca778dcebea1831e1a2eda9011' \
          'Design Amendment SHA256: 91e7c782dcce65ad1db7c4af7758338da6f18ce4af450263b83fb2d530de7d90' \
          'Design Parent Blob: 3aabbb1488c8d2aa5d0e7d2e19b579d63388dfd0' \
          'Design Parent SHA256: 513b2d23614f2474eae902a3cf2f08497baeb944eafaa3d230f7c4086ac69c85' \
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
