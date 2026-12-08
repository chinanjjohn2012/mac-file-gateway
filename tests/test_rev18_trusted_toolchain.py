"""Rev1.8 synthetic full-module input contract. No startup code is executed."""
import os
import sys
import runpy
from types import SimpleNamespace
from pathlib import Path
import unittest
from unittest.mock import patch
import repeatable_dev_control as c
import repeatable_dev_local as local
import repeatable_dev_entry as entry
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


class ActualRoleObservationTests(unittest.TestCase):
    def setup_observation(self,h,inputs,paths,stack):
        inputs['trusted_toolchain']['installations']['service_python']['version']=sys.version.split()[0]
        inputs['runtime']=[sys.implementation.cache_tag,sys.implementation.cache_tag,'1.2.3','1.2.3']
        adapter=SimpleNamespace(inputs=inputs,paths=paths,prepared=h.p)
        entries={name:str(paths[role]) for name,role in entry.SERVICE_ENTRIES.items()}
        stack.enter_context(patch.object(sys,'executable',str(paths['service_python'])))
        stack.enter_context(patch.object(sys,'prefix',str(paths['service_python'].parent.parent)))
        stack.enter_context(patch.object(sys,'base_prefix',str(h.root/'base')))
        stack.enter_context(patch.dict(sys.modules,{name:SimpleNamespace(__file__=origin) for name,origin in entries.items()}))
        stack.enter_context(patch.object(entry.importlib.metadata,'distribution',return_value=SimpleNamespace(version='1.2.3',locate_file=lambda name:paths['service_pytest'])))
        return adapter,entries

    def test_actual_loaded_roles_and_version_match(self):
        from contextlib import ExitStack
        with legacy_inputs() as (h,inputs,paths,home),ExitStack() as stack:
            adapter,entries=self.setup_observation(h,inputs,paths,stack)
            value=entry.observe_service_runtime(adapter)
            self.assertEqual(value['entries'],entries)
            self.assertEqual(set(value['loaded']),set(entries))
            entry.verify_service_runtime_witness(adapter,value)
            value['python_version']='wrong'
            with self.assertRaisesRegex(ValueError,'runtime observation mismatch'):
                entry.verify_service_runtime_witness(adapter,value)

    def test_actual_lookup_and_loaded_role_contradiction(self):
        from contextlib import ExitStack
        with legacy_inputs() as (h,inputs,paths,home),ExitStack() as stack:
            adapter,entries=self.setup_observation(h,inputs,paths,stack)
            sys.modules.pop('httpx2')
            with patch.object(entry.importlib.util,'find_spec',return_value=SimpleNamespace(origin=entries['httpx2'])):
                self.assertNotIn('httpx2',entry.observe_service_runtime(adapter)['loaded'])
            foreign=old.put(h.root/'other/httpx2/__init__.py',b'inert other')
            sys.modules['httpx2']=SimpleNamespace(__file__=str(foreign))
            with self.assertRaisesRegex(ValueError,'runtime observation mismatch'):
                entry.observe_service_runtime(adapter)

    def test_known_protected_source_shadow_refuses(self):
        from contextlib import ExitStack
        with legacy_inputs() as (h,inputs,paths,home),ExitStack() as stack:
            adapter,_=self.setup_observation(h,inputs,paths,stack)
            foreign=old.put(h.root/'other/gateway/__init__.py',b'inert shadow')
            with patch.dict(sys.modules,{'gateway':SimpleNamespace(__file__=str(foreign))}):
                with self.assertRaisesRegex(ValueError,'protected product source shadow'):
                    entry.observe_service_runtime(adapter)

    def test_exact_first_install_module_origin_guard(self):
        with legacy_inputs() as (h,inputs,paths,home):
            source=h.p/'source'
            exact=old.put(source/'tools/mvp_exec_first_install.py',b'inert actual file')
            wrong=old.put(h.root/'other/tools/mvp_exec_first_install.py',b'inert wrong file')
            for candidate in (wrong,exact):
                with self.subTest(candidate=candidate),patch.object(sys,'argv',['-c',str(source)]),patch.object(sys,'path',list(sys.path)),patch.object(entry.importlib.util,'find_spec',return_value=SimpleNamespace(origin=str(candidate))),patch.object(runpy,'run_module') as call:
                    if candidate==wrong:
                        with self.assertRaisesRegex(SystemExit,'source shadow'):
                            exec(compile(local.FIRST_INSTALL_PROGRAM,'<synthetic first install>','exec'),{})
                        call.assert_not_called()
                    else:
                        exec(compile(local.FIRST_INSTALL_PROGRAM,'<synthetic first install>','exec'),{})
                        call.assert_called_once_with('tools.mvp_exec_first_install',run_name='__main__')
