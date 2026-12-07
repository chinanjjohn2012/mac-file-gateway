"""Rev1.7 contract oracles. Synthetic files only; no selected tools executed."""
import os
from pathlib import Path
import unittest
from unittest.mock import patch
import test_fix004_startup as startup
import test_fix004_review_findings as findings

NS = startup.NS

class TestRev17Permissions(unittest.TestCase):
    def helper(self):
        return findings.IntegratedPins('test_actual_verify_pins_legal_profile')

    def test_installed_directory_writability(self):
        for mode in (0o755, 0o775, 0o777):
            with self.subTest(mode=oct(mode)), startup.fixture() as m:
                m.cellar_site.chmod(mode)
                m.psite.chmod(mode)
                NS['verify_python_startup'](m.inputs, m.paths, m.pins)

    def test_installed_files_all_selected_roles(self):
        with startup.fixture(integrated=True) as m:
            helper = self.helper()
            prepared = helper.prepare(m)
            helper.verify(m, prepared)
            for role, pin in m.pins.items():
                p = Path(pin['resolved'])
                p.chmod(0o777 if role in NS['TOOL_ROLES'] or role == 'pipenv_interpreter' else 0o666)
            for p in (m.sc, m.dh, m.psite/'distutils-precedence.pth', m.psite/'homebrew_deps.pth'):
                p.chmod(0o666)
            cache = m.write(m.dh.parent/'__pycache__/__init__.cpython-314.pyc', b'inert cache')
            cache.chmod(0o666)
            m.bind(cache.parent)
            m.profile['caches'][str(cache)] = startup.sha(cache)
            self.assertEqual(helper.verify(m, prepared), m.paths)

    def test_prior_owner_group_metadata_not_source_drift(self):
        with startup.fixture() as m:
            target = str(m.brew/'Cellar')
            for trace in m.profile['directories'].values():
                for row in trace['chain']:
                    if row[0] == target:
                        row[2][2] += 10000
                        row[2][3] += 10000
            NS['verify_python_startup'](m.inputs, m.paths, m.pins)

    def test_current_other_owner_directory_and_selector(self):
        with startup.fixture() as m:
            original = Path.lstat
            selected = {m.brew/'Cellar', m.sc, m.dh, m.psite/'homebrew_deps.pth'}
            class OtherOwner:
                def __init__(self, st):
                    self.st = st
                    self.st_uid = os.geteuid() + 10000
                    self.st_gid = os.getegid() + 10000
                def __getattr__(self, name):
                    return getattr(self.st, name)
            def lstat(path):
                st = original(path)
                return OtherOwner(st) if path in selected else st
            with patch.object(Path, 'lstat', lstat):
                NS['verify_python_startup'](m.inputs, m.paths, m.pins)

    def test_real_content_change_still_refuses(self):
        with startup.fixture() as m:
            m.dh.chmod(0o666)
            m.dh.write_bytes(b'# changed selected content')
            with self.assertRaises(ValueError):
                NS['verify_python_startup'](m.inputs, m.paths, m.pins)

    def test_protected_selected_path_still_strict(self):
        with startup.fixture(integrated=True) as m:
            helper = self.helper()
            prepared = helper.prepare(m)
            p = m.write(prepared/'source/tool', b'INERT TOOL')
            p.chmod(0o777)
            m.paths['go'] = p
            m.pins['go'] = {'path':str(p), 'resolved':str(p), 'sha256':startup.sha(p)}
            import json
            tool = prepared/'private/mvp-exec-tools.json'
            data = json.loads(tool.read_bytes())
            data['executables']['go'] = str(p)
            tool.write_text(json.dumps(data))
            m.inputs['tools_sha256'] = startup.sha(tool)
            with self.assertRaises(ValueError):
                helper.verify(m, prepared)

    def test_protected_s3_venv_root_not_relaxed(self):
        with startup.fixture(integrated=True) as m:
            helper = self.helper()
            prepared = helper.prepare(m)
            m.s3.chmod(0o775)
            with self.assertRaises(ValueError):
                helper.verify(m, prepared)

    def test_protected_private_config_still_strict(self):
        with startup.fixture(integrated=True) as m:
            helper = self.helper()
            prepared = helper.prepare(m)
            (prepared/'private/mvp-exec-tools.json').chmod(0o666)
            with self.assertRaises(ValueError):
                helper.verify(m, prepared)

    def test_installed_git_config_and_protected_checkout_config(self):
        with startup.fixture(integrated=True) as m:
            helper = self.helper()
            prepared = helper.prepare(m)
            # These are inert, explicitly selected synthetic config bytes.
            config = m.write(m.user/'.gitconfig', b'[core]\n')
            config.chmod(0o666)
            m.inputs['git_configs'][str(config)] = startup.sha(config)
            self.assertEqual(helper.verify(m, prepared), m.paths)
            protected = m.write(prepared/'source/.git/config', b'[core]\n')
            protected.chmod(0o666)
            m.inputs['git_configs'][str(protected)] = startup.sha(protected)
            with self.assertRaises(ValueError):
                helper.verify(m, prepared)

    def test_generic_hash_reader_remains_strict(self):
        with startup.fixture() as m:
            p = m.write(m.top/'protected-record', b'inert')
            p.chmod(0o666)
            with self.assertRaises(ValueError):
                NS['hash_file'](p)

    def test_protected_hardlink_alias_not_relaxed(self):
        with startup.fixture(integrated=True) as m:
            helper = self.helper()
            prepared = helper.prepare(m)
            protected = m.write(prepared/'source/protected', b'INERT TOOL')
            target = m.paths['go']
            target.unlink()
            os.link(protected, target)
            target.chmod(0o777)
            m.pins['go']['sha256'] = startup.sha(target)
            with self.assertRaises(ValueError):
                helper.verify(m, prepared)

    def test_ordinary_installed_hardlink_not_exclusive_writer_gate(self):
        with startup.fixture(integrated=True) as m:
            helper = self.helper()
            prepared = helper.prepare(m)
            target = m.paths['go']
            os.link(target, target.with_name('another-installed-name'))
            target.chmod(0o777)
            self.assertEqual(helper.verify(m, prepared), m.paths)

    def test_legacy_selected_installed_role_writability(self):
        import test_repeatable_local as legacy
        h = legacy.LocalTests('test_exact_tool_venv_pins_and_no_relocation')
        try:
            h.setUp()
            inputs, paths, home = h.pins()
            for role, p in paths.items():
                p.chmod(0o777 if role in NS['TOOL_ROLES'] else 0o666)
            with patch.dict(os.environ, {'HOME':str(home), 'PATH':str(paths['git'].parent)}, clear=True):
                self.assertEqual(NS['verify_pins'](inputs,h.p),paths)
        finally:
            h.doCleanups()

    def test_external_package_and_bundle_protected(self):
        with startup.fixture() as m:
            package = m.top/'controller'
            bundle = m.write(m.top/'bundle.json', b'inert')
            control = m.write(package/'local.py', b'inert')
            ordinary = m.write(m.top/'installed.py', b'inert')
            scope = NS['InstalledInputScope'](None, package, bundle)
            for path in (bundle, control, ordinary):
                path.chmod(0o666)
            self.assertEqual(scope.read(ordinary),startup.sha(ordinary))
            for path in (bundle,control):
                with self.assertRaises(ValueError):
                    scope.read(path)

    def test_installed_reader_binds_classification_to_open_sample(self):
        # Deterministic synthetic replacement at the observation boundary.
        # Both files are inert and within this private temporary fixture.
        with startup.fixture() as m:
            selected = m.write(m.top/'selected.py', b'inert')
            replacement = m.write(m.top/'replacement.py', b'inert')
            selected.chmod(0o666)
            replacement.chmod(0o666)
            scope = NS['InstalledInputScope']()
            original = NS['_hash_file']
            def replace_before_read(path, limit, **kwargs):
                replacement.replace(path)
                return original(path, limit, **kwargs)
            with patch.dict(NS, {'_hash_file':replace_before_read}):
                with self.assertRaisesRegex(ValueError, 'identity drift before open'):
                    scope.read(selected)
