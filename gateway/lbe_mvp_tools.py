"""Operator-selected native tools for the six-command local_best_effort MVP.

A private startup-only JSON file, NOT the public Workspace schema or a
per-request environment, fixes exactly one Python, Pipenv and Go executable:
  <private_config_dir>/mvp-exec-tools.json
  {"executables":{"python":"/abs/python","pipenv":"/abs/pipenv","go":"/abs/go"}}

No tool path, shell selection or environment override is accepted from REST,
MCP or a Workspace root.  This is light local tool identity, not a sandbox,
image/loader attestation, executable authority or native test qualification.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import pwd
import stat
from typing import TYPE_CHECKING

from .private_fs import PrivateFileError, read_private_file, read_private_json
from .lbe_worker import LbeNoChildStarted

if TYPE_CHECKING:
    from .lbe_worker import LbeWorkPlan

_TOOL_NAMES = frozenset({"python", "pipenv", "go"})
_PRIVATE_FILENAME = "mvp-exec-tools.json"


@dataclass(frozen=True)
class _Executable:
    selected: str
    resolved: str
    identity: tuple[int, int, int, int, int]
    interpreter: str | None
    interpreter_identity: tuple[int, int, int, int, int] | None
    launch: str
    python_context: _PythonContext | None


@dataclass(frozen=True)
class _PythonContext:
    # Keep the absolute invocation name, separate from the checked target.
    launch: str
    directories: tuple[tuple[str, int, int], ...]
    configs: tuple[tuple[str, tuple[int, ...], str, str] | None, ...]
    venv_roots: tuple[str, ...]
    homes: tuple[tuple[str, int, int], ...]
    traversed: tuple[str, ...]
    links: tuple[tuple[str, int, int, int, str], ...]


def _directory_identity(path: Path) -> tuple[str, int, int]:
    st = path.stat()
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError("Python context directory is unavailable")
    return str(path), st.st_dev, st.st_ino


def _venv_config(path: Path) -> tuple[str, tuple[int, ...], str, str] | None:
    """Pin an existing small regular pyvenv.cfg, including its actual bytes.

    Missing is also an input identity. Never follow a redirected config or
    read from a special file. This is not package/source closure or isolation.
    """
    def signature(st: os.stat_result) -> tuple[int, ...]:
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
                or not 0 < st.st_size <= 65536):
            raise ValueError("invalid Python venv configuration file")
        return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink,
                st.st_size, st.st_mtime_ns, st.st_ctime_ns)

    try:
        expected = signature(path.lstat())
    except FileNotFoundError:
        return None
    data = read_private_file(path, max_bytes=65536)
    if len(data) != expected[4] or signature(path.lstat()) != expected:
        raise ValueError("Python venv configuration changed during read")
    homes = []
    for line in data.decode("utf-8").splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip().lower() == "home":
            homes.append(value.strip())
    if len(homes) != 1 or not Path(homes[0]).is_absolute():
        raise ValueError("Python venv requires a single absolute home")
    return str(path), expected, hashlib.sha256(data).hexdigest(), homes[0]


def _trace_venv_path(path: str, expected: str) -> tuple[
        tuple[str, ...], tuple[tuple[str, int, int, int, str], ...],
        tuple[tuple[str, int, int], ...]]:
    """Record actual link hops, including those hidden in a target's parents.

    A venv invocation follows links at exec time. Do not allow a link in a
    Workspace to become part of this newly preserved invocation path.
    """
    pending = list(Path(path).parts[1:])
    current = Path("/")
    traversed = []
    links = []
    directories = []
    while pending:
        part = pending.pop(0)
        if part == "..":
            current = current.parent
            continue
        candidate = current / part
        traversed.append(str(candidate))
        st = candidate.lstat()
        if not stat.S_ISLNK(st.st_mode):
            if stat.S_ISDIR(st.st_mode):
                directories.append((str(candidate), st.st_dev, st.st_ino))
            current = candidate
            continue
        if len(links) >= 40:
            raise ValueError("Python venv link chain too long")
        target = os.readlink(candidate)
        links.append((str(candidate), st.st_dev, st.st_ino, st.st_ctime_ns, target))
        target_path = Path(target)
        if target_path.is_absolute():
            current = Path("/")
            pending = list(target_path.parts[1:]) + pending
        else:
            pending = list(target_path.parts) + pending
    if str(current) != expected:
        raise ValueError("Python venv link target changed")
    return tuple(traversed), tuple(links), tuple(directories)


def _python_context(path: str, resolved: str) -> _PythonContext:
    # CPython selects its virtual environment using the invocation path,
    # NOT just the file reached after following the final executable symlink.
    original_dir = Path(path).parent
    selected_dir = original_dir.resolve(strict=True)
    selected = selected_dir / Path(path).name
    if str(selected.resolve(strict=True)) != resolved:
        raise ValueError("selected Python target changed")
    resolved_dir = Path(resolved).parent
    directories = []
    configs = []
    venv_roots = []
    homes = []
    traversed = []
    links = []

    def trace(value: str, expected: str) -> None:
        paths, hops, dir_ids = _trace_venv_path(value, expected)
        traversed.extend(paths)
        links.extend(hops)
        directories.extend(dir_ids)

    def inspect(directory: Path) -> tuple:
        # Resolve each candidate independently: A/bin may be a link to
        # B/bin, but A/pyvenv.cfg still belongs to the original invocation.
        # Read only the canonical, type-checked configuration objects.
        observed = []
        root = directory.parent.resolve(strict=True)
        for candidate in (directory.parent, directory):
            actual = candidate.resolve(strict=True)
            directories.append(_directory_identity(actual))
            cfg = _venv_config(actual / "pyvenv.cfg")
            configs.append(cfg)
            observed.append(cfg)
            if cfg is not None:
                venv_roots.append(str(root))
                home = Path(cfg[3]).resolve(strict=True)
                homes.append(_directory_identity(home))
                trace(cfg[3], str(home))
        return tuple(observed)

    original_configs = inspect(original_dir)
    selected_configs = (original_configs if original_dir == selected_dir
                        else inspect(selected_dir))
    # An outside alias with no competing original configuration can select
    # the canonical venv directory. An explicit, different configuration
    # (even byte-identical at a different location) is ambiguous: never
    # silently discard it or select a different environment.
    if any(original_configs) and original_configs != selected_configs:
        raise ValueError("ambiguous original Python venv configuration")

    # Preserve the old physical executable for ordinary (non-venv) aliases.
    # For a venv, normalize only the directory, never the final executable
    # name. Both original and normalized configuration absences are pinned.
    launch = resolved
    if any(selected_configs):
        launch = str(selected)
    elif resolved_dir != selected_dir:
        inspect(resolved_dir)
    if venv_roots:
        # The configured name may traverse Workspace links which disappear
        # when its parent is canonicalized. Bind the entire original chain
        # as well as the actual launch chain to startup and prelaunch checks.
        trace(path, resolved)
        if launch != path:
            trace(launch, resolved)
    return _PythonContext(launch, tuple(directories), tuple(configs),
                          tuple(venv_roots), tuple(homes),
                          tuple(traversed), tuple(links))


def _identity(path: str) -> tuple[int, int, int, int, int]:
    st = os.stat(path)
    # The operator-selected native tool is a trusted LOCAL OS input, not
    # an independently private 0700 control file. Phase1 explicitly permits
    # Homebrew-style 0775 binaries. Keep immutable metadata identity and
    # absolute selector checks, but do not impose an unapproved owner/mode
    # admission policy on legitimate local binaries.
    if not stat.S_ISREG(st.st_mode) or not os.access(path, os.X_OK):
        raise ValueError("selected tool is not a regular executable")
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_mode)


def _snapshot(path: str, *, python: bool = False) -> _Executable:
    if (type(path) is not str or not path.startswith("/")
            or any(part in {"", ".", ".."} for part in path.split("/")[1:])
            or len(path.encode("utf-8", errors="strict")) > 4096):
        raise ValueError("selected executable must be an absolute canonical path")
    resolved = str(Path(path).resolve(strict=True))
    if not os.path.isabs(resolved):
        raise ValueError("selected executable must resolve to an absolute path")
    identity = _identity(resolved)
    with open(resolved, "rb") as f:
        first = f.read(256)
    interpreter = None
    interp_id = None
    if first.startswith(b"#!"):
        # In a shebang the OS selects an interpreter, not the visible script.
        # Reject /usr/bin/env or a relative interpreter which could silently
        # choose a different tool using a mutable PATH.
        line = first.split(b"\n", 1)[0][2:].strip()
        parts = line.split()
        if not parts:
            raise ValueError("selected script is missing a shebang interpreter")
        candidate = os.fsdecode(parts[0])
        if (not candidate.startswith("/")
                or candidate.endswith("/env")
                or any(part in {"", ".", ".."} for part in candidate.split("/")[1:])):
            raise ValueError("selected script interpreter is not absolute")
        interpreter = str(Path(candidate).resolve(strict=True))
        interp_id = _identity(interpreter)
    context = _python_context(path, resolved) if python and interpreter is None else None
    launch = context.launch if context is not None else resolved
    return _Executable(path, resolved, identity, interpreter, interp_id, launch, context)


@dataclass(frozen=True)
class MvpTrustedTools:
    """Exactly three startup-frozen tool identities, no public grant fields."""

    python: _Executable
    pipenv: _Executable
    go: _Executable
    home: str

    @classmethod
    def load(cls, config_dir: str | Path, *,
             workspace_roots: tuple[str, ...]) -> "MvpTrustedTools":
        raw = read_private_json(Path(config_dir) / _PRIVATE_FILENAME)
        if (type(raw) is not dict or set(raw) != {"executables"}
                or type(raw["executables"]) is not dict
                or set(raw["executables"]) != _TOOL_NAMES):
            raise PrivateFileError("Invalid private MVP executable selection.")
        try:
            tools = {name: _snapshot(raw["executables"][name], python=name == "python")
                     for name in sorted(_TOOL_NAMES)}
            # A local Workspace whose File API could rewrite a selected
            # executable or its script interpreter is not an operator tool.
            roots = tuple(Path(root).resolve(strict=True)
                          for root in workspace_roots)
            for selected in tools.values():
                candidates = (selected.resolved, selected.selected,
                              selected.interpreter, selected.launch)
                if selected.python_context is not None:
                    context = selected.python_context
                    candidates += tuple(cfg[0] for cfg in context.configs if cfg is not None)
                    candidates += tuple(home[0] for home in context.homes)
                    candidates += context.traversed
                    if context.venv_roots:
                        # Physical directory identities also catch aliases on
                        # case-insensitive/firmlink filesystems. Do not let a
                        # newly preserved Python path traverse Workspace data.
                        root_ids = {_directory_identity(root)[1:] for root in roots}
                        visited_ids = {item[1:] for item in context.directories}
                        if root_ids & visited_ids:
                            raise ValueError("Python venv traverses Workspace")
                        venv_ids = {_directory_identity(Path(venv))[1:]
                                    for venv in context.venv_roots}
                        root_ancestors = {_directory_identity(parent)[1:]
                                          for root in roots
                                          for parent in (root, *root.parents)}
                        if venv_ids & root_ancestors:
                            raise ValueError("Workspace overlaps Python venv")
                    if any(Path(venv).is_relative_to(root) or root.is_relative_to(venv)
                           for venv in context.venv_roots for root in roots):
                        raise ValueError("Python venv overlaps Workspace")
                if any(Path(value).is_relative_to(root)
                       for value in candidates if value is not None
                       for root in roots):
                    raise ValueError("MVP executable overlaps Workspace")
            home = pwd.getpwuid(os.geteuid()).pw_dir
            if not home.startswith("/") or not Path(home).is_dir():
                raise ValueError("MVP home is unavailable")
            return cls(tools["python"], tools["pipenv"], tools["go"], home)
        except (OSError, ValueError, UnicodeError, RuntimeError) as exc:
            raise PrivateFileError(
                "Private MVP executable selection is unavailable.") from None

    def _get(self, name: str) -> _Executable:
        if name == "python":
            return self.python
        if name == "pipenv":
            return self.pipenv
        if name == "go":
            return self.go
        raise LbeNoChildStarted("no child: unrecognized six-command tool")

    def select_launch(self, plan: "LbeWorkPlan", *,
                      workspace_root: Path) -> tuple[list[str], dict[str, str]]:
        """Recheck startup-pinned file and shebang before Popen, no child."""
        name = "pipenv" if plan.runner == "pipenv" else plan.requested_argv[0]
        tool = self._get(name)
        try:
            current = _snapshot(tool.selected, python=name == "python")
            if current != tool:
                raise ValueError("selected executable changed after startup")
            # The executable chosen by the server is always an absolute path
            # even when the public request uses the fixed logical token.
            argv = [tool.launch, *plan.effective_argv[1:]]
            # The direct Python child retains the selected venv context.
            # Go and Pipenv keep their previous deterministic PATH recipe.
            python_path = self.python.launch if name == "python" else self.python.resolved
            dirs = (
                str(Path(python_path).parent),
                str(Path(self.pipenv.resolved).parent),
                str(Path(self.go.resolved).parent),
                "/usr/bin", "/bin", "/usr/sbin", "/sbin",
            )
            # Stable deduplicated search path, not inherited PATH or cwd.
            paths = tuple(dict.fromkeys(dirs))
            env = {
                "PATH": os.pathsep.join(paths),
                "HOME": self.home,
                "TMPDIR": "/tmp",
                "LANG": "C",
                "LC_ALL": "C",
                "PYTHONUNBUFFERED": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            if name == "go":
                env.update(GOFLAGS="", GOENV="off",
                           GOTOOLCHAIN="local", CGO_ENABLED="0")
            if name == "pipenv":
                project = workspace_root / plan.runner_project
                pipfile = project / "Pipfile"
                python = project / ".venv" / "bin" / "python"
                venv_dir = project / ".venv"
                venv_bin = venv_dir / "bin"
                # The project-local virtualenv directory, and its bin
                # directory, must themselves be real directories. Resolving
                # python alone silently follows a .venv -> external symlink,
                # allowing Pipenv to select an unapproved external venv.
                # A standard bin/python executable symlink is still accepted
                # when its target independently passes trusted-tool checks.
                venv_st = os.lstat(venv_dir)
                bin_st = os.lstat(venv_bin)
                if (not pipfile.is_file() or pipfile.is_symlink()
                        or not stat.S_ISDIR(venv_st.st_mode)
                        or not stat.S_ISDIR(bin_st.st_mode)
                        or not python.is_file()
                        or not os.access(python, os.X_OK)):
                    raise ValueError("selected Pipenv project is incomplete")
                # PIPENV_VENV_IN_PROJECT alone documents the preferred
                # location, but does not select the exact interpreter.
                # Validate the existing project-local interpreter's resolved
                # executable before asking Pipenv to run the fixed command.
                # An ordinary venv/bin/python symlink is allowed; its target
                # must be a regular executable controlled by this operator.
                selected_python = str(python.resolve(strict=True))
                _identity(selected_python)
                env.update(
                    PIPENV_PIPFILE=str(pipfile),
                    PIPENV_PYTHON=str(python),
                    PIPENV_NOSPIN="1",
                    PIPENV_IGNORE_VIRTUALENVS="1",
                    PIPENV_VENV_IN_PROJECT="1",
                    PIPENV_DONT_LOAD_ENV="1",
                )
            return argv, env
        except (OSError, ValueError, UnicodeError, RuntimeError):
            raise LbeNoChildStarted(
                "no child: selected local tool or runtime changed") from None
