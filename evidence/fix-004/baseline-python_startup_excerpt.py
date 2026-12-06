def verify_python_startup(inputs, paths, pins):
    """Check selected venv/Pipenv startup paths and conventional base roots.

    Actual versions and additional effective import roots (including reviewed
    .pth import effects) must be qualified in the exact input envelope. This
    is not a proof of the complete dynamically loaded dependency graph.
    """
    required=set()
    archives=set()
    cfg_roles={'service_python':'service_pyvenv','s3_python':'s3_pyvenv',
               'pipenv_interpreter':'pipenv_pyvenv'}
    for role,cfg_role in cfg_roles.items():
        if role not in paths:
            continue
        path=paths[role]; real=Path(pins[role]['resolved'])
        prefixes={path.parent.parent,real.parent.parent}
        for executable in (path,real):
            c.require(not os.path.lexists(executable.parent/'pyvenv.cfg'), 'executable-directory pyvenv.cfg not qualified')
        cfg_path=path.parent.parent/'pyvenv.cfg'
        if os.path.lexists(cfg_path):
            c.require(paths.get(cfg_role)==cfg_path, 'unbound interpreter pyvenv.cfg')
            cfg=cfg_path.read_text()
            c.require(len(cfg.encode('utf-8'))<=65536 and re.findall(r'(?im)^include-system-site-packages\s*=\s*(\S+)\s*$',cfg)==['false'], 'venv system site packages not disabled')
            homes=re.findall(r'(?im)^home\s*=\s*([^\r\n]+)',cfg)
            c.require(len(homes)<=1,'ambiguous venv home')
            if homes:
                home=Path(homes[0].strip())
                c.require(home.is_absolute() and home.is_dir(), 'unqualified venv home')
                prefixes.add(home.resolve(strict=True).parent)
        else:
            # A base interpreter can enable the actual user's site directory.
            # This DEV controller supports only the already selected isolated
            # venv launch form; do not infer user-site exclusion from a pin.
            c.require(False, 'missing selected pyvenv.cfg; nonvenv startup not qualified')
        for prefix in prefixes:
            # Alternate base cfg must not silently change the selected prefix.
            other=prefix/'pyvenv.cfg'
            if other!=cfg_path:
                c.require(not os.path.lexists(other), 'unbound base pyvenv.cfg')
            for lib in (prefix/'lib',prefix/'lib64'):
                if not os.path.lexists(lib):
                    continue
                c.require(lib.resolve(strict=True)==lib and lib.is_dir(),'redirected Python lib root')
                for q in lib.iterdir():
                    if re.fullmatch(r'python[0-9]+\.zip',q.name):
                        archives.add(str(q))
                    elif re.fullmatch(r'python[0-9]+\.[0-9]+',q.name):
                        required.add(str(q))
                        for child in ('site-packages','lib-dynload'):
                            if os.path.lexists(q/child):required.add(str(q/child))
    # A shebang script's directory may be sys.path[0]. Fixed fixture cwd
    # contents are checked separately before the positive requests.
    if 'pipenv_interpreter' in paths:
        required.add(str(Path(pins['pipenv']['resolved']).parent))
    required.update(str(paths[r].parent.parent) for r in ('service_pytest','s3_pytest'))
    startup=inputs['startup']
    c.require(type(startup) is dict and required<=set(startup),'missing startup inventory')
    for site_dir,expected in startup.items():
        q=Path(site_dir)
        if expected is None:
            c.require(q.is_absolute() and not os.path.lexists(q),'new startup path')
        else:
            verify_startup_directory(q,expected)
    # Bind plain .pth path additions, including their current absence. Code
    # import lines require the separate reviewed source/effect qualification.
    for site_dir,expected in startup.items():
        if expected is None:continue
        for name in expected:
            if not name.endswith('.pth'):continue
            for line in (Path(site_dir)/name).read_text().splitlines():
                if not line or line.startswith(('#','import ','import\t')):continue
                target=(Path(site_dir)/line.rstrip()).resolve(strict=False)
                c.require(str(target) in startup or str(target) in inputs.get('startup_archives',{}),'unbound .pth target')
    approved=inputs.get('startup_archives',{})
    c.require(type(approved) is dict and archives<=set(approved),'unbound Python zip startup input')
    for name,expected in approved.items():
        q=Path(name)
        c.require(q.is_absolute(),'noncanonical startup archive')
        if expected is None:
            c.require(not os.path.lexists(q),'new startup archive')
        else:
            c.require(c.is_digest(expected) and hash_file(q)==expected,'startup archive drift')
