# Rev1.6: narrow, offline-verifiable Homebrew startup profile. No launch here.
BREW_ROOT = Path('/opt/homebrew')
MAC_LIBRARY_SITE = Path('/Library/Python/3.14/site-packages')
BREW_PROFILE = 'homebrew-python3.14.7-pipenv2026.7.1'
BREW_SELECTOR_HASHES = {
    'sitecustomize.py': 'cbf9d8d0f07943b63ed5e5983e2b33d91fadc54251e66df7eb7c31f1b816b5d6',
    'distutils-precedence.pth': '2638ce9e2500e572a5e0de7faed6661eb569d1b696fcba07b0dd223da5f5d224',
    'homebrew_deps.pth': 'bc44ac0adf4ae1932ff005ab5cb4ccc98d61796441b10f0566c01d9da58d723e',
}


def brew_layout():
    cellar = BREW_ROOT/'Cellar/python@3.14/3.14.7'
    framework = cellar/'Frameworks/Python.framework/Versions/3.14'
    pipenv = BREW_ROOT/'Cellar/pipenv/2026.7.1/libexec'
    return cellar, framework, pipenv


def startup_path(value):
    c.require(type(value) is str and value.startswith('/') and str(Path(value)) == value
              and '..' not in Path(value).parts and value != '/', 'noncanonical startup spelling')
    return Path(value)


def approved_brew_link(path, raw):
    """Only the named layout aliases; exact observed raw hops are separately pinned."""
    cellar, framework, pipenv = brew_layout()
    target = Path(os.path.normpath(str(path.parent/raw)))
    framework_site = framework/'lib/python3.14/site-packages'
    cellar_site = cellar/'lib/python3.14/site-packages'
    global_site = BREW_ROOT/'lib/python3.14/site-packages'
    fixed = {pipenv/'lib64': pipenv/'lib', framework_site: cellar_site,
             BREW_ROOT/'opt/python@3.14': cellar, cellar_site: global_site,
             global_site: cellar_site}
    if path in fixed:
        return target == fixed[path]
    for formula in ('certifi', 'python-tk@3.14', 'python-gdbm@3.14'):
        root = BREW_ROOT/'Cellar'/formula
        if path == BREW_ROOT/'opt'/formula:
            return target.parent == root and bool(re.fullmatch(r'[0-9][A-Za-z0-9._-]*', target.name))
    return False


def startup_directory_trace(path):
    """Pin physical directory identities and every raw hop, including absent tails.

    Called only for bounded, separately approved startup inputs. This is not a
    race-free sandbox. No selector code or interpreter is executed.
    """
    path = startup_path(str(path))
    todo = list(path.parts[1:]); current = Path('/'); chain = []; links = 0
    def metadata(st):
        return [st.st_dev, st.st_ino, st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)]
    def directory(p, st):
        c.require(stat.S_ISDIR(st.st_mode) and st.st_uid in (0, os.geteuid())
                  and not st.st_mode & 0o022, 'unsafe startup directory')
        chain.append([str(p), 'directory', metadata(st)])
    directory(current, current.lstat())
    while todo:
        c.require(len(chain) < 256, 'startup link chain too long')
        part = todo.pop(0)
        if part == '.': continue
        if part == '..':
            c.require(current != Path('/'), 'startup alias escapes root')
            current = current.parent; continue
        q = current/part
        try:
            st = q.lstat()
        except FileNotFoundError:
            c.require(not os.path.lexists(path), 'startup presence drift')
            return {'resolved': None, 'chain': chain, 'missing': str(q)}
        if stat.S_ISLNK(st.st_mode):
            links += 1; raw = os.readlink(q)
            c.require(links <= 24 and st.st_uid in (0, os.geteuid())
                      and approved_brew_link(q, raw), 'unapproved startup alias')
            # A link to an absent target is not an approved absent optional root.
            try:
                real = q.resolve(strict=True)
            except (OSError, RuntimeError) as e:
                raise ValueError('dangling or looped startup alias') from e
            c.require(real.is_dir() and real.is_relative_to(BREW_ROOT), 'startup alias escapes Homebrew')
            chain.append([str(q), 'link', metadata(st), raw])
            target = Path(raw)
            if target.is_absolute():
                current = Path('/'); todo = list(target.parts[1:]) + todo
            else:
                todo = list(target.parts) + todo
        else:
            directory(q, st); current = q
    c.require(path.resolve(strict=True) == current, 'startup path changed while checking')
    return {'resolved': str(current), 'chain': chain, 'missing': None}


def verify_homebrew_startup(inputs, paths, pins):
    """Exact reviewed profile only. Private qualification must separately establish
    necessary startup effects and source/cache provenance; not dynamic graph proof.
    """
    profile = inputs['homebrew_startup']
    c.require(type(profile) is dict and set(profile) == {'design', 'kind', 'directories', 'contexts', 'sources', 'caches'}
              and profile['design'] == c.DESIGN and profile['kind'] == BREW_PROFILE,
              'unsupported Homebrew startup profile')
    for key in ('directories','contexts','sources','caches'):
        c.require(type(profile[key]) is dict, 'invalid startup profile field')
    c.require('SETUPTOOLS_USE_DISTUTILS' not in os.environ, 'unqualified startup environment selector')
    cellar, base, pipenv = brew_layout()
    base_exe = base/'bin/python3.14'; wrapper = pipenv/'bin/pipenv'
    c.require(paths.get('base_python') == base_exe and pins['base_python']['resolved'] == str(base_exe)
              and paths.get('pipenv_interpreter') == pipenv/'bin/python'
              and pins['pipenv']['resolved'] == str(wrapper), 'unqualified Homebrew executable layout')
    c.require(all(pins[r]['sha256'] == pins['base_python']['sha256'] for r in
                  ('service_python','s3_python','pipenv_interpreter')), 'unexpected Python executable bytes')
    c.require(pins['pipenv_interpreter']['resolved'] == str(base_exe), 'unexpected Pipenv interpreter')
    startup = inputs['startup']; archive_pins = inputs.get('startup_archives', {})
    c.require(type(startup) is dict and type(archive_pins) is dict, 'missing startup inventory')
    traces = profile['directories']; seen = {}; needed_dirs = set(); needed_roots = set(); needed_archives = set()
    def bound(q):
        name = str(q); needed_dirs.add(name)
        if name not in seen:
            c.require(name in traces, 'missing startup directory binding')
            current = startup_directory_trace(q)
            c.require(current == traces[name], 'startup directory/link identity drift')
            seen[name] = current
        resolved = seen[name]['resolved']
        return Path(resolved) if resolved is not None else None
    def root(q):
        name = str(q); needed_roots.add(name); real = bound(q)
        c.require(name in startup, 'missing startup selector inventory')
        c.require((real is None) == (startup[name] is None), 'startup root presence mismatch')
        return name
    def lib_roots(prefix):
        roots = []
        for libname in ('lib','lib64'):
            lib = prefix/libname; bound(lib)
            for suffix in ('python3.14','python3.14/site-packages','python3.14/lib-dynload'):
                roots.append(root(lib/suffix))
            archive = lib/'python314.zip'; needed_archives.add(str(archive))
            # This narrow profile does not qualify a selectable Python zip.
            c.require(str(archive) in archive_pins and archive_pins[str(archive)] is None
                      and not os.path.lexists(archive), 'unqualified startup archive')
        return roots
    base_roots = lib_roots(base)
    # opt prefix rewrites in the observed sitecustomize source.
    opt = BREW_ROOT/'opt/python@3.14'; bound(opt)
    opt_base = opt/'Frameworks/Python.framework/Versions/3.14'
    c.require(bound(opt) == cellar and bound(opt_base) == base, 'Homebrew opt selection drift')
    base_roots += lib_roots(opt_base)
    base_site = root(cellar/'lib/python3.14/site-packages')
    global_site = root(BREW_ROOT/'lib/python3.14/site-packages')
    lib_site = root(MAC_LIBRARY_SITE)
    home = Path(os.environ['HOME'])
    user_site = root(home/'Library/Python/3.14/lib/python/site-packages')
    local_site = root(home/'.local/lib/python3.14/site-packages')
    certifi = root(BREW_ROOT/'opt/certifi/lib/python3.14/site-packages')
    splits = [root(BREW_ROOT/'opt'/name/'libexec') for name in ('python-tk@3.14','python-gdbm@3.14')]
    wrapper_dir = root(wrapper.parent)
    # The exact observed aliases must still select their known physical endpoints.
    c.require(bound(pipenv/'lib64') == bound(pipenv/'lib') and bound(pipenv/'lib') is not None
              and bound(base/'lib/python3.14/site-packages') == bound(cellar/'lib/python3.14/site-packages')
              and bound(cellar/'lib/python3.14/site-packages') is not None, 'Homebrew alias endpoint mismatch')
    role_roots = {}; system_site = {}
    c.require(paths['service_python'].parent.parent != paths['s3_python'].parent.parent
              and all(not paths[r].parent.parent.is_relative_to(BREW_ROOT) for r in ('service_python','s3_python')),
              'service and S3 must remain separate real venvs')
    for role, cfgrole in (('service_python','service_pyvenv'),('s3_python','s3_pyvenv'),('pipenv_interpreter','pipenv_pyvenv')):
        executable = paths[role]; real = Path(pins[role]['resolved']); prefix = executable.parent.parent
        c.require(bound(prefix) == prefix and bound(executable.parent) == executable.parent,
                  'selected venv directory redirected')
        cfg = prefix/'pyvenv.cfg'
        c.require(paths.get(cfgrole) == cfg and hash_file(cfg,65536) == pins[cfgrole]['sha256'], 'selected venv cfg drift')
        for q in {executable.parent/'pyvenv.cfg', real.parent/'pyvenv.cfg', real.parent.parent/'pyvenv.cfg', base/'pyvenv.cfg'} - {cfg}:
            c.require(not os.path.lexists(q), 'alternate interpreter cfg')
        values = {}
        for line in cfg.read_text().splitlines():
            key, sep, value = line.partition('=')
            if sep: values.setdefault(key.strip().lower(), []).append(value.strip())
        keys = values.get('include-system-site-packages', [])
        c.require(keys in (['false'], ['true']) and (keys == ['false'] or role == 'pipenv_interpreter'),
                  'venv isolation required outside Pipenv wrapper')
        system_site[role] = keys == ['true']
        homes = values.get('home', [])
        c.require(len(homes) == 1, 'unqualified venv home')
        home_bin = startup_path(homes[0].strip())
        c.require(home_bin in (base/'bin', opt/'bin') and bound(home_bin) is not None,
                  'unqualified Homebrew venv home')
        c.require(not os.path.lexists(home_bin/'pyvenv.cfg'), 'alternate home cfg')
        if home_bin == opt/'bin':
            # Homebrew formula bin is versioned; its actual directory is bound.
            c.require(bound(home_bin).is_relative_to(cellar), 'Homebrew home escaped selected version')
        role_roots[role] = lib_roots(prefix)
    # Verify exact selector inventories once per physical root, but never lose
    # lexical aliases: a relative .pth target is checked from each spelling.
    checked = {}; expected_homebrew_site = bound(base/'lib/python3.14')
    c.require(expected_homebrew_site is not None and startup[str(base/'lib/python3.14')].get('sitecustomize.py') == BREW_SELECTOR_HASHES['sitecustomize.py'],
              'missing reviewed Homebrew sitecustomize')
    mandatory_roots = set(needed_roots)
    c.require(startup[str(pipenv/'lib/python3.14/site-packages')].get('homebrew_deps.pth') == BREW_SELECTOR_HASHES['homebrew_deps.pth']
              and startup[str(pipenv/'lib/python3.14/site-packages')].get('distutils-precedence.pth') == BREW_SELECTOR_HASHES['distutils-precedence.pth'],
              'missing reviewed Pipenv startup selectors')
    additions = {}; imports = {}; processed = set(); pending = sorted(mandatory_roots)
    while pending:
        name = pending.pop()
        if name in processed: continue
        processed.add(name)
        q = startup_path(name); root(q)
        actual = bound(q); expected = startup[name]
        if actual is None: continue
        c.require(type(expected) is dict, 'bad startup selector inventory')
        identity = tuple(seen[name]['chain'][-1][2][:2])
        if identity in checked:
            c.require(checked[identity] == expected, 'aliased selector inventory disagrees')
        else:
            verify_startup_directory(actual, expected); checked[identity] = expected
        additions[name] = []; imports[name] = set()
        for file, sha in expected.items():
            c.require((actual/file).lstat().st_uid in (0, os.geteuid()), 'untrusted startup selector owner')
            if file in ('sitecustomize.py','usercustomize.py'):
                c.require(file == 'sitecustomize.py' and sha == BREW_SELECTOR_HASHES[file]
                          and actual == expected_homebrew_site, 'unknown customization effect')
                continue
            for line in (actual/file).read_text().splitlines():
                if not line.strip() or line.startswith('#'): continue
                if line.startswith(('import ','import\t')):
                    c.require(file in ('distutils-precedence.pth','homebrew_deps.pth')
                              and sha == BREW_SELECTOR_HASHES[file], 'unqualified executable .pth effect')
                    if file == 'distutils-precedence.pth': imports[name].add('_distutils_hack')
                    else:
                        c.require(actual == bound(pipenv/'lib/python3.14/site-packages') and bound(Path(certifi)) is not None,
                                  'unqualified Homebrew dependency effect')
                        additions[name].append(certifi); pending.append(certifi)
                    continue
                target = str(Path(os.path.normpath(str(q/line.rstrip()))))
                c.require(target in startup, 'unbound .pth target')
                additions[name].append(target); pending.append(target)
    c.require(set(startup) == processed, 'unrelated startup root')
    c.require(set(archive_pins) == needed_archives, 'unexpected startup archive inventory')
    # Bound the reviewed candidate roots per invocation. They are conservative
    # source-selection sets, not claims about the actual dynamic sys.path order.
    # All competing sources are rejected rather than assuming an order wins.
    contexts = profile['contexts']; sources = profile['sources']; caches = profile['caches']; seen_caches = set()
    common = [n for n in base_roots if not n.endswith('/site-packages')] + splits
    wanted = {'service': ('service_python', {'pytest','httpx2','uvicorn','mcp'}),
              'direct': ('service_python', {'pytest'}), 's3': ('s3_python', {'pytest'}),
              'pipenv': ('pipenv_interpreter', {'pipenv'})}
    c.require(set(contexts) == set(sources) == set(wanted), 'missing invocation-specific startup binding')
    def source_candidates(names, module):
        found = set()
        for name in names:
            actual = bound(Path(name))
            if actual is None: continue
            for q in actual.glob(module + '.*'):
                c.require(q.name == module+'.py', 'unqualified alternative startup source')
                found.add(q)
            pkg = actual/module
            if pkg.is_dir() or pkg.is_symlink():
                c.require(bound(pkg)==pkg, 'redirected startup package')
                init = pkg/'__init__.py'
                c.require(init.is_file(), 'unqualified namespace/startup package')
                c.require(not any(p.name!='__init__.py' for p in pkg.glob('__init__.*')), 'unqualified alternative package source')
                found.add(init)
        return found
    for ctx, (role, modules) in wanted.items():
        initial = list(common) + list(role_roots[role])
        if role == 'pipenv_interpreter': initial += [wrapper_dir]
        if system_site[role]:
            initial += [n for n in base_roots if n.endswith('/site-packages')] + [base_site,global_site,lib_site,user_site,local_site]
        # Follow explicit, already hash-checked .pth additions to a fixed point.
        required = set(initial); pending = list(initial); executed_imports = set()
        while pending:
            name = pending.pop(); executed_imports.update(imports.get(name,set()))
            for target in additions.get(name,[]):
                if target not in required: required.add(target); pending.append(target)
        names = contexts[ctx]
        c.require(type(names) is list and all(type(n) is str for n in names)
                  and len(names) == len(set(names)) and set(names) == required,
                  'incomplete or unexpected invocation root inventory')
        modules = modules | executed_imports | {'site','sitecustomize'}
        if ctx == 'pipenv' and certifi in required: modules.add('certifi')
        c.require(type(sources[ctx]) is dict and set(sources[ctx]) == modules,
                  'missing necessary startup source selections')
        for module in sorted(modules):
            candidates = source_candidates(names, module)
            pin = sources[ctx][module]
            c.require(type(pin) is dict and set(pin)=={'path','sha256'} and c.is_digest(pin['sha256']), 'invalid startup source pin')
            source = startup_path(pin['path'])
            if module == 'site':
                c.require(source == expected_homebrew_site/'site.py', 'unqualified base site source')
            c.require(candidates == {source} and source.lstat().st_uid in (0, os.geteuid())
                      and hash_file(source,2*1024**2) == pin['sha256'],
                      'startup source missing, competing or changed')
            # Recognized cache names are not presumed equivalent to source. A
            # separate exact reviewed digest must cover any selectable cache.
            cache_dir = source.parent/'__pycache__'
            if bound(cache_dir) is not None:
                c.require(bound(cache_dir)==cache_dir, 'redirected startup cache directory')
                for cache in cache_dir.glob(source.stem+'.*.pyc'):
                    name = str(cache); seen_caches.add(name)
                    c.require(name in caches and c.is_digest(caches[name]) and cache.lstat().st_uid in (0, os.geteuid())
                              and hash_file(cache,2*1024**2)==caches[name],
                              'unqualified startup bytecode cache')
        # Required entry pins cannot silently switch to a competing package.
        for module, pin_role in ({'pytest':'service_pytest','httpx2':'httpx2','uvicorn':'uvicorn','mcp':'mcp'} if ctx=='service' else
                                 {'pytest':'service_pytest'} if ctx=='direct' else {'pytest':'s3_pytest'} if ctx=='s3' else {}).items():
            c.require(sources[ctx][module]['path'] == str(paths[pin_role]) and sources[ctx][module]['sha256'] == pins[pin_role]['sha256'],
                      'selected package entry mismatch')
    c.require(set(caches) == seen_caches, 'startup cache inventory drift')
    c.require(set(startup) == needed_roots and set(traces) == needed_dirs, 'unexpected startup inventory')


