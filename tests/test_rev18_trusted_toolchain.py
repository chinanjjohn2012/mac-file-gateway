"""Rev1.8 synthetic full-module input contract. No startup code is executed."""
import os
from pathlib import Path
import unittest
from unittest.mock import patch
import repeatable_dev_control as c
import repeatable_dev_local as local
import test_repeatable_local as old
from test_rev17_fix_findings import legacy_inputs


class TrustedToolchainTests(unittest.TestCase):
    def test_distinct_installed_site_roots_and_ordinary_hooks(self):
        with legacy_inputs() as (h,inputs,paths,home):
            cellar=h.root/'Cellar/python/3.15/lib/python3.15/site-packages'
            global_site=h.root/'global/lib/python3.15/site-packages'
            for root in (cellar,global_site,paths['pipenv_entry'].parent.parent):
                old.put(root/'ordinary.pth',b'import never_execute_this_fixture\n')
                old.put(root/'sitecustomize.py',b'raise AssertionError("not executed")\n')
            self.assertNotEqual(cellar.stat().st_ino,global_site.stat().st_ino)
            self.assertEqual(local.verify_pins(inputs,h.p),paths)

    def test_selected_tool_alias_and_changed_version_rebound(self):
        with legacy_inputs() as (h,inputs,paths,home):
            real=old.put(h.root/'Cellar/go/2.0/bin/go',b'inert changed version',0o700)
            alias=h.root/'opt/go'
            alias.parent.mkdir();alias.symlink_to(real.parent.parent,target_is_directory=True)
            invoke=alias/'bin/go'
            tool=h.p/'private/mvp-exec-tools.json'
            import json
            data=json.loads(tool.read_bytes());data['executables']['go']=str(invoke)
            tool.write_text(json.dumps(data));inputs['tools_sha256']=old.sha(tool.read_bytes())
            inputs['pins']['go']={'path':str(invoke),'resolved':str(real),'sha256':old.sha(real.read_bytes())}
            inputs['trusted_toolchain']['installations']['go']['version']='2.0'
            self.assertEqual(local.verify_pins(inputs,h.p)['go'],invoke)
            replacement=old.put(h.root/'Cellar/go/3.0/bin/go',b'inert changed version',0o700)
            alias.unlink();alias.symlink_to(replacement.parent.parent,target_is_directory=True)
            with self.assertRaises(ValueError):local.verify_pins(inputs,h.p)

    def test_old_missing_mixed_and_unknown_profiles_refuse(self):
        import copy
        with legacy_inputs() as (h,inputs,paths,home):
            for mutation in ('missing','old','mixed','unknown','no-provenance'):
                b=copy.deepcopy(inputs)
                if mutation=='missing':b.pop('trusted_toolchain')
                if mutation=='old':b['trusted_toolchain']['design']='31e70613fc5411aa7278d4df21e4be60ef0c9cf3'
                if mutation=='mixed':b['startup']={}
                if mutation=='unknown':b['trusted_toolchain']['kind']='unknown'
                if mutation=='no-provenance':b['trusted_toolchain']['installations'].pop('base_python')
                with self.subTest(mutation=mutation),self.assertRaises(ValueError):local.verify_pins(b,h.p)

    def test_unknown_required_role_and_wrong_entry_refuse(self):
        with legacy_inputs() as (h,inputs,paths,home):
            saved=inputs['pins'].pop('pipenv_entry')
            with self.assertRaises(ValueError):local.verify_pins(inputs,h.p)
            wrong=old.put(paths['pipenv_entry'].parent.parent/'wrong/__init__.py',b'inert')
            inputs['pins']['pipenv_entry']={'path':str(wrong),'resolved':str(wrong),'sha256':old.sha(wrong.read_bytes())}
            with self.assertRaises(ValueError):local.verify_pins(inputs,h.p)
            inputs['pins']['pipenv_entry']=saved
            self.assertEqual(local.verify_pins(inputs,h.p),paths)

    def test_privilege_bits_all_selected_tools(self):
        with legacy_inputs() as (h,inputs,paths,home):
            for role in local.TOOL_ROLES:
                p=paths[role];p.chmod(0o4700)
                try:
                    with self.subTest(role=role),self.assertRaisesRegex(ValueError,'privilege-changing'):
                        local.verify_pins(inputs,h.p)
                finally:p.chmod(0o700)

    def test_missing_or_wrong_wrapper_shebang(self):
        with legacy_inputs() as (h,inputs,paths,home):
            for raw in (b'not a wrapper\n', b'#!/wrong/python\n'):
                paths['pipenv'].write_bytes(raw)
                inputs['pins']['pipenv']['sha256']=old.sha(raw)
                with self.assertRaisesRegex(ValueError,'Pipenv'):
                    local.verify_pins(inputs,h.p)

    def test_mismatched_uid_refuses(self):
        with legacy_inputs() as (h,inputs,paths,home):
            with patch.object(os,'getuid',return_value=os.geteuid()+1),self.assertRaisesRegex(ValueError,'matching nonroot'):
                local.verify_pins(inputs,h.p)

    def test_mismatched_gid_refuses(self):
        with legacy_inputs() as (h,inputs,paths,home):
            with patch.object(os,'getegid',return_value=os.getgid()+1),self.assertRaisesRegex(ValueError,'matching nonroot'):
                local.verify_pins(inputs,h.p)

    def test_duplicate_cfg_even_rehashed_refuses(self):
        with legacy_inputs() as (h,inputs,paths,home):
            p=paths['service_pyvenv'];p.write_bytes(p.read_bytes()+b'  include-system-site-packages = true\n')
            inputs['pins']['service_pyvenv']['sha256']=old.sha(p.read_bytes())
            with self.assertRaisesRegex(ValueError,'ambiguous venv cfg'):local.verify_pins(inputs,h.p)

    def test_necessary_package_drift_refuses(self):
        with legacy_inputs() as (h,inputs,paths,home):
            paths['pipenv_entry'].write_bytes(b'changed selected package source')
            with self.assertRaisesRegex(ValueError,'source bytes drift'):local.verify_pins(inputs,h.p)

    def test_ambient_injection_still_refuses(self):
        with patch.dict(os.environ,{'PATH':'/usr/bin','HOME':'/safe','PYTHONPATH':'/not-read'},clear=True):
            with self.assertRaisesRegex(ValueError,'ambient selector'):local.check_environment('/usr/bin')
        with patch.dict(os.environ,{'PATH':'/usr/bin','HOME':'/safe','SETUPTOOLS_USE_DISTUTILS':'stdlib'},clear=True):
            with self.assertRaisesRegex(ValueError,'ambient selector'):local.check_environment('/usr/bin')
