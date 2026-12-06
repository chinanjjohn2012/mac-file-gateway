def verify_startup_directory(path, expected):
    """Bound, non-executing check of startup selectors in a selected import root.

    Known reviewed .pth and source customization files are allowed by exact
    digest. Other importable forms (packages, bytecode, native extensions,
    links) are not part of this narrow qualified startup model.
    """
    c.require(type(expected) is dict and path.is_absolute() and path.resolve(strict=True)==path
              and path.is_dir(), 'bad selected startup directory')
    actual={}
    for q in path.iterdir():
        name=q.name
        if any(name==module or name.startswith(module+'.') for module in ('sitecustomize','usercustomize')):
            c.require(name in ('sitecustomize.py','usercustomize.py'), 'unqualified customization form')
        elif not name.endswith('.pth'):
            continue
        c.require(name in expected, 'startup selector drift')
        actual[name]=hash_file(q,2*1024**2)
    c.require(actual==expected, 'startup selector drift')

