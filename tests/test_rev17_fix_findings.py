"""Rev1.7 FIX: B/C independent counterexamples, full module, inert T0 only."""
from contextlib import contextmanager, ExitStack
import copy
import os
from pathlib import Path
import unittest
from unittest.mock import patch
import zipfile
import test_fix004_startup as startup
import test_repeatable_local as legacy

NS = startup.NS

@contextmanager
def case_lookup(aliases):
    """Model only lookup on case-insensitive POSIX; real FD/bytes/inodes."""
    def remap(path):
        if not isinstance(path, (str, os.PathLike)):
            return path
        q = Path(path)
        for alias, actual in aliases:
            if q.is_relative_to(alias):
                return actual / q.relative_to(alias)
        return path
    with ExitStack() as stack:
        for name in ('lstat', 'stat', 'open'):
            original = getattr(os, name)
            def wrapped(path, *args, _original=original, **kwargs):
                return _original(remap(path), *args, **kwargs)
            stack.enter_context(patch.object(os, name, wrapped))
        yield

@contextmanager
def legacy_inputs():
    h = legacy.LocalTests('test_exact_tool_venv_pins_and_no_relocation')
    try:
        h.setUp()
        inputs, paths, home = h.pins()
        with patch.dict(os.environ, {'HOME':str(home), 'PATH':str(paths['git'].parent)}, clear=True):
            yield h, inputs, paths, home
    finally:
        h.doCleanups()

class Rev17FixFindings(unittest.TestCase):
    def test_protected_file_case_aliases(self):
        with startup.fixture() as m:
            prepared = m.top/'Prepared'
            package = m.top/'Controller'
            bundle = m.write(m.top/'Bundle.json', b'inert bundle')
            files = [(m.write(prepared/'reports/Result', b'inert receipt'),m.top/'prepared/reports/Result'),
                     (m.write(package/'local.py', b'inert code'),m.top/'controller/local.py'),
                     (bundle,m.top/'bundle.json')]
            scope = NS['InstalledInputScope'](prepared,package,bundle)
            for actual, alias in files:
                actual.chmod(0o666)
                with self.subTest(alias=alias.name):
                    with self.assertRaises(ValueError):
                        scope.read(actual)
                    mappings = [(m.top/'prepared',prepared),(m.top/'controller',package),
                                (m.top/'bundle.json',bundle)]
                    with case_lookup(mappings):
                        self.assertEqual((alias.stat().st_dev,alias.stat().st_ino),(actual.stat().st_dev,actual.stat().st_ino))
                        self.assertEqual(alias.stat().st_nlink,1)
                        with self.assertRaisesRegex(ValueError,'unsafe bound input'):
                            scope.read(alias)

    def test_protected_directory_case_aliases(self):
        with startup.fixture() as m:
            prepared=m.top/'Prepared'
            private=prepared/'private'
            s3=prepared/'workspace/py-pipenv/.venv'
            for p in (private,s3):
                p.mkdir(parents=True)
                p.chmod(0o775)
            scope=NS['InstalledInputScope'](prepared)
            alias=m.top/'prepared'
            with case_lookup([(alias,prepared)]):
                for p in (private,s3):
                    with self.subTest(path=p.name):
                        with self.assertRaisesRegex(ValueError,'unsafe protected startup directory'):
                            NS['startup_directory_trace'](alias/p.relative_to(prepared),scope)

    def test_protected_trace_metadata_kept_under_case_alias(self):
        with startup.fixture() as m:
            prepared=m.top/'Prepared'
            private=prepared/'private';private.mkdir(parents=True)
            scope=NS['InstalledInputScope'](prepared)
            alias=m.top/'prepared'
            with case_lookup([(alias,prepared)]):
                current=NS['startup_directory_trace'](alias/'private',scope)
                previous=copy.deepcopy(current)
                previous['chain'][-1][2][2] += 10000
                self.assertNotEqual(NS['startup_trace_identity'](current,scope),
                                    NS['startup_trace_identity'](previous,scope))

    def test_distinct_case_and_aliased_installed_descendant_positive(self):
        with startup.fixture() as m:
            prepared=m.top/'Prepared'
            pkg=m.write(prepared/'workspace/py-pipenv/.venv/lib/selected.py',b'inert dependency')
            distinct=m.write(m.top/'prepared/lib/ordinary.py',b'inert ordinary')
            scope=NS['InstalledInputScope'](prepared)
            for p in (pkg,distinct):
                p.chmod(0o666);p.parent.chmod(0o777)
            self.assertEqual(scope.read(distinct),startup.sha(distinct))
            self.assertEqual(scope.read(pkg),startup.sha(pkg))
            # A separate spelling model, not the existing distinct case tree.
            alt=m.top/'PREPARED'
            with case_lookup([(alt,prepared)]):
                alias=alt/pkg.relative_to(prepared)
                self.assertEqual(scope.read(alias),startup.sha(pkg))
                NS['startup_directory_trace'](alias.parent,scope)

    def test_selected_pth_archive_writability_and_real_drift(self):
        with legacy_inputs() as (h,inputs,paths,home):
            site=paths['service_pytest'].parent.parent
            archive=site/'known-installed.zip'
            with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_STORED) as z:
                z.writestr('inert.txt','not executable')
            selector=legacy.put(site/'known-archive.pth',b'known-installed.zip\n',0o644)
            inputs['startup'][str(site)][selector.name]=startup.sha(selector)
            inputs['startup_archives']={str(archive):startup.sha(archive)}
            archive.chmod(0o644)
            self.assertEqual(NS['verify_pins'](inputs,h.p),paths)
            for mode in (0o664,0o666):
                archive.chmod(mode)
                with self.subTest(mode=oct(mode)):
                    self.assertEqual(NS['verify_pins'](inputs,h.p),paths)
            archive.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError,'startup archive drift'):
                NS['verify_pins'](inputs,h.p)

    def test_selected_git_include_writability_and_real_drift(self):
        with legacy_inputs() as (h,inputs,paths,home):
            root=legacy.put(home/'.gitconfig',b'[include]\n path = configs/selected.cfg\n',0o644)
            include=legacy.put(home/'configs/selected.cfg',b'[include]\n path = "nested config.cfg"\n',0o644)
            nested=legacy.put(home/'configs/nested config.cfg',b'[core]\n',0o644)
            for p in (root,include,nested):
                inputs['git_configs'][str(p)]=startup.sha(p)
            self.assertEqual(NS['verify_pins'](inputs,h.p),paths)
            for p in (include,nested):p.chmod(0o666)
            self.assertEqual(NS['verify_pins'](inputs,h.p),paths)
            nested.write_bytes(b'[core]\n# changed\n')
            with self.assertRaisesRegex(ValueError,'Git config drift'):
                NS['verify_pins'](inputs,h.p)

    def test_unselected_extra_archive_and_config_remain_strict(self):
        with legacy_inputs() as (h,inputs,paths,home):
            archive=legacy.put(h.root/'not-selected.zip',b'inert archive',0o666)
            inputs['startup_archives']={str(archive):startup.sha(archive)}
            with self.assertRaisesRegex(ValueError,'unsafe bound input'):
                NS['verify_pins'](inputs,h.p)
            archive.chmod(0o644)
            config=legacy.put(home/'not-selected.cfg',b'[core]\n',0o666)
            inputs['git_configs'][str(config)]=startup.sha(config)
            with self.assertRaisesRegex(ValueError,'unsafe bound input'):
                NS['verify_pins'](inputs,h.p)

    def test_selected_include_protected_role_remains_strict(self):
        with legacy_inputs() as (h,inputs,paths,home):
            target=legacy.put(h.p/'private/protected.cfg',b'[core]\n',0o666)
            root=legacy.put(home/'.gitconfig',('[include]\n path = '+str(target)+'\n').encode(),0o644)
            for p in (root,target):inputs['git_configs'][str(p)]=startup.sha(p)
            with self.assertRaisesRegex(ValueError,'unsafe bound input'):
                NS['verify_pins'](inputs,h.p)


    def test_inactive_gitdir_include_retains_strict_reader(self):
        with legacy_inputs() as (h,inputs,paths,home):
            root=legacy.put(home/'.gitconfig',b'[includeIf "gitdir:/never-selected/"]\n path = extra.cfg\n',0o644)
            extra=legacy.put(home/'extra.cfg',b'[core]\n',0o644)
            for p in (root,extra):inputs['git_configs'][str(p)]=startup.sha(p)
            self.assertEqual(NS['verify_pins'](inputs,h.p),paths)
            extra.chmod(0o666)
            with self.assertRaisesRegex(ValueError,'unsafe bound input'):
                NS['verify_pins'](inputs,h.p)

    def test_unsupported_git_include_condition_retains_strict_reader(self):
        with legacy_inputs() as (h,inputs,paths,home):
            root=legacy.put(home/'.gitconfig',b'[includeIf "unsupported:example"]\n path = extra.cfg\n',0o644)
            extra=legacy.put(home/'extra.cfg',b'[core]\n',0o666)
            for p in (root,extra):inputs['git_configs'][str(p)]=startup.sha(p)
            with self.assertRaisesRegex(ValueError,'unsafe bound input'):
                NS['verify_pins'](inputs,h.p)

    def test_inactive_git_include_cannot_promote_nested_target(self):
        with legacy_inputs() as (h,inputs,paths,home):
            root=legacy.put(home/'.gitconfig',b'[includeIf "gitdir:/never-selected/"]\n path = parent.cfg\n',0o644)
            parent=legacy.put(home/'parent.cfg',b'[include]\n path = nested.cfg\n',0o644)
            nested=legacy.put(home/'nested.cfg',b'[core]\n',0o666)
            for p in (root,parent,nested):inputs['git_configs'][str(p)]=startup.sha(p)
            with self.assertRaisesRegex(ValueError,'unsafe bound input'):
                NS['verify_pins'](inputs,h.p)

    def test_unconditional_reachability_survives_unresolved_git_condition(self):
        with legacy_inputs() as (h,inputs,paths,home):
            root=legacy.put(home/'.gitconfig',b'[includeIf "gitdir:/never-selected/"]\n path = extra.cfg\n[include]\n path = extra.cfg\n',0o644)
            extra=legacy.put(home/'extra.cfg',b'[include]\n path = nested.cfg\n',0o666)
            nested=legacy.put(home/'nested.cfg',b'[core]\n',0o666)
            for p in (root,extra,nested):inputs['git_configs'][str(p)]=startup.sha(p)
            self.assertEqual(NS['verify_pins'](inputs,h.p),paths)
