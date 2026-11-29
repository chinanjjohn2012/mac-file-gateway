#!/bin/bash
# LOCAL rev1.1 M1 candidate. Never import product code before qualification.
set -eu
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
          'The final native entrypoint needs the separately approved actual host, inputs and one-run control.'
        ;;
    --run)
        printf '%s\n' 'BLOCKED: LOCAL_NATIVE_NOT_AUTHORIZED; M1 first-foreign admission is not activated.' >&2
        exit 78
        ;;
    *)
        printf '%s\n' 'Usage: bash tools/local_mvp_acceptance.sh [--plan|--help|--run]' >&2
        exit 64
        ;;
esac
