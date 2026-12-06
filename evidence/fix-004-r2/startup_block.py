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
    # The exceptional profile must affirmatively bind the wrapper itself,
    # not merely a separately pinned interpreter beside a non-script file.
    c.require(hash_file(wrapper) == pins['pipenv']['sha256'], 'Pipenv wrapper bytes drift')
    with wrapper.open('rb') as stream:
        first = stream.readline(4097)
    c.require(first == b'#!' + str(paths['pipenv_interpreter']).encode('utf-8') + b'\n',
              'Homebrew wrapper requires exact absolute Python shebang')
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
    # Rev1.6: inventory does not imply that .pth files execute. Only the
    # explicitly supported site-processing stages below apply their effects.
    checked = {}; inventoried = set(); expected_homebrew_site = bound(base/'lib/python3.14')
    c.require(expected_homebrew_site is not None and startup[str(base/'lib/python3.14')].get('sitecustomize.py') == BREW_SELECTOR_HASHES['sitecustomize.py'],
              'missing reviewed Homebrew sitecustomize')
    c.require(startup[str(pipenv/'lib/python3.14/site-packages')].get('homebrew_deps.pth') == BREW_SELECTOR_HASHES['homebrew_deps.pth']
              and startup[str(pipenv/'lib/python3.14/site-packages')].get('distutils-precedence.pth') == BREW_SELECTOR_HASHES['distutils-precedence.pth'],
              'missing reviewed Pipenv startup selectors')
    def inventory(name):
        q = startup_path(name); root(q); actual = bound(q); expected = startup[name]
        if name in inventoried: return actual
        inventoried.add(name)
        if actual is None: return None
        c.require(type(expected) is dict, 'bad startup selector inventory')
        identity = tuple(seen[name]['chain'][-1][2][:2])
        if identity in checked:
            c.require(checked[identity] == expected, 'aliased selector inventory disagrees')
        else:
            verify_startup_directory(actual, expected); checked[identity] = expected
        for file, sha in expected.items():
            st = (actual/file).lstat()
            c.require(st.st_uid in (0, os.geteuid()), 'untrusted startup selector owner')
            if file in ('sitecustomize.py','usercustomize.py'):
                c.require(file == 'sitecustomize.py' and sha == BREW_SELECTOR_HASHES[file]
                          and actual == expected_homebrew_site, 'unknown customization effect')
        return actual
    for name in sorted(needed_roots): inventory(name)
    c.require(set(archive_pins) == needed_archives, 'unexpected startup archive inventory')
    # The known customization rewrites Cellar site-packages to the global
    # spelling. Require the same physical endpoint; never assume a prefix
    # rewrite preserves selection when the actual directories differ.
    c.require(bound(Path(global_site)) == bound(Path(base_site)), 'Homebrew global site rewrite changes physical root')

    contexts = profile['contexts']; sources = profile['sources']; caches = profile['caches']; seen_caches = set()
    stdlib = [n for n in base_roots if not n.endswith('/site-packages')]
    common = stdlib + splits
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
    def source_at(ctx, module, names):
        c.require(type(sources[ctx]) is dict and module in sources[ctx], 'missing necessary startup source selections')
        pin = sources[ctx][module]
        c.require(type(pin) is dict and set(pin)=={'path','sha256'} and c.is_digest(pin['sha256']), 'invalid startup source pin')
        source = startup_path(pin['path'])
        if module == 'site':
            c.require(source == expected_homebrew_site/'site.py', 'unqualified base site source')
        c.require(source_candidates(names,module) == {source} and source.lstat().st_uid in (0, os.geteuid())
                  and hash_file(source,2*1024**2) == pin['sha256'],
                  'startup source missing, competing or changed at required stage')
        return source

    def actions(name):
        # CPython 3.14.7 site.addpackage decodes utf-8-sig before recognizing
        # import prefixes. Reject undecodable text rather than guessing locale.
        actual = inventory(name)
        if actual is None: return []
        result = []
        for file, sha in sorted(startup[name].items()):
            if file in ('sitecustomize.py','usercustomize.py'): continue
            selector = actual/file
            c.require(not file.startswith('.') and not getattr(selector.lstat(), 'st_flags', 0) & getattr(stat, 'UF_HIDDEN', 0),
                      'hidden .pth processing is not qualified')
            raw = selector.read_bytes()
            c.require(hashlib.sha256(raw).hexdigest() == sha, 'startup selector bytes drift')
            try:
                lines = raw.decode('utf-8-sig', errors='strict').splitlines()
            except UnicodeDecodeError as exc:
                raise ValueError('unsupported .pth encoding') from exc
            for line in lines:
                if not line.strip() or line.startswith('#'): continue
                if line.startswith(('import ','import\t')):
                    c.require(file in ('distutils-precedence.pth','homebrew_deps.pth')
                              and sha == BREW_SELECTOR_HASHES[file], 'unqualified executable .pth effect')
                    if file == 'distutils-precedence.pth': result.append(('import','_distutils_hack'))
                    else:
                        c.require(actual == bound(pipenv/'lib/python3.14/site-packages') and inventory(certifi) is not None,
                                  'unqualified Homebrew dependency effect')
                        result.append(('addsitedir',certifi))
                    continue
                target = str(Path(os.path.normpath(str(Path(name)/line.rstrip()))))
                c.require(target in startup, 'unbound .pth target')
                inventory(target)
                result.append(('append',target))
        return result

    # The actual selected stdlib is the canonical framework path. Other
    # possible lexical roots can guard against competitors, but cannot
    # establish that a required source is reachable earlier in startup.
    initial_std = [str(base/'lib/python3.14'), str(base/'lib/python3.14/lib-dynload')]
    for name in stdlib:
        physical = bound(Path(name))
        c.require(physical is None or physical in {bound(Path(n)) for n in initial_std},
                  'ambiguous alternate stdlib root')
    base_sites = [n for n in base_roots if n.endswith('/site-packages')] + [base_site,global_site]

    for ctx, (role, modules) in wanted.items():
        initial = list(common) + list(role_roots[role])
        if role == 'pipenv_interpreter': initial += [wrapper_dir]
        if system_site[role]: initial += base_sites + [lib_site,user_site,local_site]
        required = set(initial)
        active = {n for n in initial_std if bound(Path(n)) is not None}
        executed_imports = set(); processing = set()
        prefix = paths[role].parent.parent
        venv_sites = [n for n in role_roots[role] if n.endswith('/site-packages')]
        primary_site = str(prefix/'lib/python3.14/site-packages')
        c.require(bound(Path(primary_site)) is not None, 'missing selected venv site')

        def append_target(target):
            physical = inventory(target)
            # System/user-site permission belongs only to the wrapper. A
            # plain .pth cannot quietly make the other venvs non-isolated.
            if not system_site[role]:
                local = Path(target).is_relative_to(prefix) and (physical is None or physical.is_relative_to(prefix))
                std = target in stdlib and (physical is None or physical in {bound(Path(n)) for n in initial_std})
                c.require(local or std, 'isolated venv .pth escapes selected roots')
            required.add(target)
            if physical is not None: active.add(target)
            # IMPORTANT: a plain path append does not process its .pth files.

        def addsite(group):
            present = [n for n in dict.fromkeys(group) if inventory(n) is not None]
            if not present: return
            physical = inventory(present[0])
            c.require(all(inventory(n) == physical for n in present), 'ambiguous alternate site directory')
            c.require(physical not in processing, 'recursive startup addsitedir effect')
            processing.add(physical)
            try:
                # Alias-equivalent lexical site roots must have equivalent
                # ordered effects (including the physical relative target).
                sequences = [actions(n) for n in present]
                def effects(seq):
                    return [(kind, inventory(value) if kind in ('append','addsitedir') else value) for kind,value in seq]
                c.require(all(effects(seq)==effects(sequences[0]) for seq in sequences), 'ambiguous aliased .pth effect')
                required.update(group); active.update(present)
                for i, (kind, value) in enumerate(sequences[0]):
                    if kind == 'append':
                        for seq in sequences: append_target(seq[i][1])
                    elif kind == 'addsitedir':
                        c.require(role == 'pipenv_interpreter', 'isolated venv unexpected dependency addsitedir')
                        addsite([value])
                    else:
                        # The known distutils hook executes at this exact
                        # ordered stage, before later certifi/user/global roots.
                        source_at(ctx,value,active)
                        executed_imports.add(value)
            finally:
                processing.remove(physical)

        # site.venv adds the selected venv site first; the subsequent main
        # pass adds usersite (only in the wrapper), then venv/base sites.
        # Treat the alternate macOS user/global candidates conservatively;
        # they cannot satisfy required earlier imports merely by being pinned.
        addsite(venv_sites)
        if system_site[role]: addsite([user_site])
        addsite(venv_sites)
        if system_site[role]:
            # /Library and .local are optional candidate roots, not assumed
            # to be active in this framework Python. Unknown effects there
            # are refused until separately supported by an exact profile.
            for optional in (lib_site,local_site):
                c.require(not startup[optional] or not any(n.endswith('.pth') for n in startup[optional]),
                          'ambiguous optional site processing')
            addsite([n for n in base_sites if n != global_site])
        # The reviewed sitecustomize source must be reachable before its
        # own path rewrite/addsitedir and split-module append effects.
        source_at(ctx,'sitecustomize',active)
        if system_site[role]: addsite([global_site])
        for name in splits:
            if inventory(name) is not None: active.add(name)
        if role == 'pipenv_interpreter' and inventory(wrapper_dir) is not None: active.add(wrapper_dir)
        names = contexts[ctx]
        c.require(type(names) is list and all(type(n) is str for n in names)
                  and len(names) == len(set(names)) and set(names) == required,
                  'incomplete or unexpected invocation root inventory')
        modules = modules | executed_imports | {'site','sitecustomize'}
        if ctx == 'pipenv' and certifi in required: modules.add('certifi')
        c.require(type(sources[ctx]) is dict and set(sources[ctx]) == modules,
                  'missing necessary startup source selections')
        for module in sorted(modules):
            # Both the reachable roots at this stage and the conservative
            # candidate set must select the same known source. Ambiguity is
            # rejected rather than using an arbitrary profile-supplied order.
            source = source_at(ctx,module,active)
            c.require(source_candidates(names,module) == {source}, 'competing startup source')
            cache_dir = source.parent/'__pycache__'
            if bound(cache_dir) is not None:
                c.require(bound(cache_dir)==cache_dir, 'redirected startup cache directory')
                for cache in cache_dir.glob(source.stem+'.*.pyc'):
                    name = str(cache); seen_caches.add(name)
                    c.require(name in caches and c.is_digest(caches[name]) and cache.lstat().st_uid in (0, os.geteuid())
                              and hash_file(cache,2*1024**2)==caches[name],
                              'unqualified startup bytecode cache')
        for module, pin_role in ({'pytest':'service_pytest','httpx2':'httpx2','uvicorn':'uvicorn','mcp':'mcp'} if ctx=='service' else
                                 {'pytest':'service_pytest'} if ctx=='direct' else {'pytest':'s3_pytest'} if ctx=='s3' else {}).items():
            c.require(sources[ctx][module]['path'] == str(paths[pin_role]) and sources[ctx][module]['sha256'] == pins[pin_role]['sha256'],
                      'selected package entry mismatch')
    c.require(set(startup) == inventoried, 'unrelated startup root')
    c.require(set(caches) == seen_caches, 'startup cache inventory drift')
    c.require(set(startup) == needed_roots and set(traces) == needed_dirs, 'unexpected startup inventory')


