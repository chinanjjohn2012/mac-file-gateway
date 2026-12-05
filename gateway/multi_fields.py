"""Strict MCP/REST operation envelopes, validated before SDK argument coercion.

This is an adapter contract, not an authorization source. WorkspaceService and
Gateway always enforce scopes again at the actual filesystem operation.
"""
from __future__ import annotations

import json
import shlex
import sys
from typing import Any
from .core import GatewayError
from .git_policy import compile_git_command, validate_git_relative_path

# required arguments, optional arguments, and strict runtime types
# (not Pydantic coercions). Numeric bounds also enforced by Gateway.
_SPECS: dict[str, tuple[dict[str, type], dict[str, type]]] = {
    'gateway_info': ({}, {}),
    'list_workspaces': ({}, {}),
    'list_files': ({}, {'path': str, 'offset': int, 'limit': int}),
    'read_file': ({'path': str}, {'start_line': int, 'max_lines': int}),
    'search_files': ({'query': str}, {'path': str, 'file_glob': str,
                                    'max_results': int, 'case_sensitive': bool}),
    'create_directory': ({'path': str}, {'parents': bool, 'exist_ok': bool, 'dry_run': bool}),
    'delete_directory': ({'path': str}, {'dry_run': bool}),
    'create_file': ({'path': str, 'content': str}, {'dry_run': bool}),
    'write_file': ({'path': str, 'content': str, 'expected_sha256': str}, {'dry_run': bool}),
    'replace_text': ({'path': str, 'old_text': str, 'new_text': str,
                     'expected_sha256': str}, {'expected_count': int, 'dry_run': bool}),
    'delete_file': ({'path': str, 'expected_sha256': str}, {'dry_run': bool}),
    'remove_file': ({'path': str, 'expected_sha256': str}, {'dry_run': bool}),
    'unlink': ({'path': str, 'expected_sha256': str}, {'dry_run': bool}),
    'move': ({'source': str, 'destination': str, 'expected_sha256': str}, {'dry_run': bool}),
    'rename': ({'source': str, 'destination': str, 'expected_sha256': str}, {'dry_run': bool}),
    'run_command': ({'cwd': str, 'argv': list}, {'timeout_seconds': int, 'dry_run': bool}),
    'run_git': ({'command': str}, {'cwd': str, 'options': dict, 'paths': list,
                                  'timeout_seconds': int, 'dry_run': bool}),
    'local_skill_info': ({}, {}),
    'begin_local_skill': ({'skill': str, 'request': str}, {}),
    'read_skill_file': ({'skill_run_id': str, 'skill': str, 'path': str}, {}),
    'run_skill_script': ({'skill_run_id': str, 'skill': str, 'script': str},
                         {'argv': list, 'timeout_seconds': int}),
}
_GLOBAL = {'gateway_info', 'list_workspaces'}
_PHASE2 = {'local_skill_info', 'begin_local_skill',
           'read_skill_file', 'run_skill_script'}


def _log_git_request(arguments: dict[str, Any]) -> None:
    record = {
        'command': arguments.get('command'),
        'cwd': arguments.get('cwd', '.'),
        'dry_run': arguments.get('dry_run', True),
        'options': arguments.get('options', {}),
        'paths': arguments.get('paths', []),
    }
    if 'workspace' in arguments:
        record['workspace'] = arguments['workspace']
    print('git request ' + json.dumps(record, ensure_ascii=False, default=str,
                                       separators=(',', ':')),
          file=sys.stderr, flush=True)


def _log_git_argv(argv: tuple[str, ...]) -> None:
    print('git argv ' + shlex.join(('git', *argv)), file=sys.stderr, flush=True)


def validate_tool_arguments(name: str, arguments: Any, *, multi: bool) -> dict[str, Any]:
    if type(name) is not str or name not in _SPECS or (multi and name in _PHASE2):
        raise GatewayError('invalid_argument', 'This tool is not supported in this mode.')
    if type(arguments) is not dict:
        raise GatewayError('invalid_argument', 'Tool arguments must be an object.')
    required, optional = _SPECS[name]
    wanted = dict(required)
    wanted.update(optional)
    if multi and name not in _GLOBAL:
        wanted['workspace'] = str
        required = {**required, 'workspace': str}
    if set(arguments) - set(wanted) or set(required) - set(arguments):
        missing = set(required) - set(arguments)
        if multi and 'workspace' in missing:
            raise GatewayError('workspace_required', 'An explicit Workspace ID is required.')
        raise GatewayError('invalid_argument', 'Unknown or missing tool argument.')
    if any(type(arguments[k]) is not expected for k, expected in wanted.items() if k in arguments):
        raise GatewayError('invalid_argument', 'Incorrect tool argument type.')
    if 'workspace' in arguments and (not arguments['workspace'] or len(arguments['workspace']) > 32):
        raise GatewayError('workspace_not_found', 'Workspace is not available.')
    if 'argv' in arguments and (len(arguments['argv']) > 64 or
                                any(type(x) is not str for x in arguments['argv'])):
        raise GatewayError('invalid_argument', 'Invalid argv argument.')
    if name == 'run_command':
        seconds = arguments.get('timeout_seconds', 60)
        if not 1 <= seconds <= 300:
            raise GatewayError('invalid_argument', 'Exec timeout must be from 1 to 300.')
    if name == 'run_git':
        # Strict nested input validation occurs before SDK/Pydantic coercion.
        # It is pure: no Git process, repository read or symlink dereference.
        validate_git_relative_path(arguments.get('cwd', '.'))
        # Log before compile so a TypeError still shows which call arrived.
        _log_git_request(arguments)
        compiled = compile_git_command(arguments['command'], options=arguments.get('options', {}),
                                       paths=arguments.get('paths', []))
        _log_git_argv(compiled.argv)
        seconds = arguments.get('timeout_seconds', 120)
        if not 10 <= seconds <= 900:
            raise GatewayError('git_option_invalid', 'Git timeout must be from 10 to 900.')
    return arguments


__all__ = ['validate_tool_arguments']
