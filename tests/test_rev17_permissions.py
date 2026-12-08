"""Rev1.7 retained installed/protected reader boundaries on Rev1.8 inputs."""
import os
from pathlib import Path
import unittest
from unittest.mock import patch
import repeatable_dev_local as local
import test_repeatable_local as old
from test_rev17_fix_findings import legacy_inputs, startup


class TestRev18RetainedPermissions(unittest.TestCase):
    def test_installed_directories_and_files_writable(self):
        with legacy_inputs() as (h,inputs,paths,home):
            for role, p in paths.items():
                p.chmod(0o777 if role in local.TOOL_ROLES else 0o666)
            for role in ('base_python','pipenv_entry','service_pytest'):
                paths[role].parent.chmod(0o775)
            self.assertEqual(local.verify_pins(inputs,h.p),paths)

    def test_protected_selected_path_still_strict(self):
        with legacy_inputs() as (h,inputs,paths,home):
            p=old.put(h.p/'source/tool',b'inert',0o777)
            inputs['pins']['go']={'path':str(p),'resolved':str(p),'sha256':startup.sha(p)}
            with self.assertRaises(ValueError):local.verify_pins(inputs,h.p)

    def test_protected_s3_venv_root_not_relaxed(self):
        with legacy_inputs() as (h,inputs,paths,home):
            paths['s3_python'].parent.parent.chmod(0o775)
            with self.assertRaises(ValueError):local.verify_pins(inputs,h.p)

    def test_protected_private_config_still_strict(self):
        with legacy_inputs() as (h,inputs,paths,home):
            (h.p/'private/mvp-exec-tools.json').chmod(0o666)
            with self.assertRaises(ValueError):local.verify_pins(inputs,h.p)

    def test_installed_git_config_and_protected_checkout_config(self):
        with legacy_inputs() as (h,inputs,paths,home):
            config=old.put(home/'.gitconfig',b'[core]\n',0o666)
            inputs['git_configs'][str(config)]=startup.sha(config)
            self.assertEqual(local.verify_pins(inputs,h.p),paths)
            protected=old.put(h.p/'source/.git/config',b'[core]\n',0o666)
            inputs['git_configs'][str(protected)]=startup.sha(protected)
            with self.assertRaises(ValueError):local.verify_pins(inputs,h.p)

    def test_generic_hash_reader_remains_strict(self):
        with startup.fixture() as m:
            p=m.write(m.top/'protected-record',b'inert',0o666)
            with self.assertRaises(ValueError):local.hash_file(p)

    def test_protected_hardlink_alias_not_relaxed(self):
        with legacy_inputs() as (h,inputs,paths,home):
            target=paths['go']
            protected=old.put(h.p/'source/protected',target.read_bytes(),0o700)
            target.unlink();os.link(protected,target);target.chmod(0o777)
            with self.assertRaises(ValueError):local.verify_pins(inputs,h.p)

    def test_ordinary_installed_hardlink_not_exclusive_writer_gate(self):
        with legacy_inputs() as (h,inputs,paths,home):
            target=paths['go']
            os.link(target,target.with_name('another-installed-name'));target.chmod(0o777)
            self.assertEqual(local.verify_pins(inputs,h.p),paths)

    def test_external_package_and_bundle_protected(self):
        with startup.fixture() as m:
            package=m.top/'controller'
            bundle=m.write(m.top/'bundle.json',b'inert',0o666)
            control=m.write(package/'local.py',b'inert',0o666)
            ordinary=m.write(m.top/'installed.py',b'inert',0o666)
            scope=local.InstalledInputScope(None,package,bundle)
            self.assertEqual(scope.read(ordinary),startup.sha(ordinary))
            for path in (bundle,control):
                with self.assertRaises(ValueError):scope.read(path)

    def test_installed_reader_binds_classification_to_open_sample(self):
        with startup.fixture() as m:
            selected=m.write(m.top/'selected.py',b'inert',0o666)
            replacement=m.write(m.top/'replacement.py',b'inert',0o666)
            original=local._hash_file
            def replace_before_read(path,limit,**kwargs):
                replacement.replace(path)
                return original(path,limit,**kwargs)
            with patch.object(local,'_hash_file',replace_before_read):
                with self.assertRaisesRegex(ValueError,'identity drift before open'):
                    local.InstalledInputScope().read(selected)
