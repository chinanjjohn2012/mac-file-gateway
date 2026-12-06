"""Rev1.6 FIX-004 round 2: actual verifier regression, no foreign execution.
All test fixture inputs are synthetic and deliberately inert; refreshed pins
represent initial profile construction, not forged post-authorization records.
"""
from pathlib import Path
import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_fix004_startup import NS, MODE, fixture, sha


def check(m):
    return NS['verify_python_startup'](m.inputs, m.paths, m.pins)


def refresh_site(m, site):
    m.inventory(site)
    if site == m.psite:
        m.inventory(m.pvenv/'lib64/python3.14/site-packages')


def add_context(m, ctx, *roots):
    names = m.profile['contexts'][ctx]
    for root in roots:
        if str(root) not in names:
            names.append(str(root))


def move_module(m, ctx, module, target):
    pin = m.profile['sources'][ctx][module]
    old = Path(pin['path'])
    target = m.write(target, old.read_bytes())
    old.unlink()
    old.parent.rmdir()
    for q in (old.parent, old.parent/'__pycache__'):
        m.profile['directories'].pop(str(q), None)
    pin.update(path=str(target), sha256=sha(target))
    m.bind(target.parent)
    m.bind(target.parent/'__pycache__')


class ReviewRegressions(unittest.TestCase):
    def setUp(self):
        for target in ('subprocess.Popen', 'socket.socket'):
            p = patch(target, side_effect=AssertionError('foreign execution prohibited'))
            p.start()
            self.addCleanup(p.stop)

    def test_exact_legal_homebrew(self):
        with fixture() as m:
            check(m)

    def test_bom_pipenv_unknown_executable(self):
        with fixture() as m:
            raw = b'\xef\xbb\xbfimport sys\n'
            m.write(m.psite/'bom.pth', raw)
            refresh_site(m, m.psite)
            for site in (m.psite, m.pvenv/'lib64/python3.14/site-packages'):
                absent = site/'\ufeffimport sys'
                m.inventory(absent)
                add_context(m, 'pipenv', absent)
            with self.assertRaises(ValueError):
                check(m)

    def test_bom_user_site_unknown_executable(self):
        with fixture() as m:
            site = m.user/'Library/Python/3.14/lib/python/site-packages'
            m.write(site/'bom.pth', b'\xef\xbb\xbfimport sys\n')
            refresh_site(m, site)
            absent = site/'\ufeffimport sys'
            m.inventory(absent)
            add_context(m, 'pipenv', absent)
            with self.assertRaises(ValueError):
                check(m)

    def test_unknown_plain_executable_even_pinned(self):
        with fixture() as m:
            m.write(m.psite/'extra.pth', b'import sys\n')
            refresh_site(m, m.psite)
            with self.assertRaises(ValueError):
                check(m)

    def test_isolated_service_plain_user_site(self):
        with fixture() as m:
            site = m.service/'lib/python3.14/site-packages'
            user = m.user/'Library/Python/3.14/lib/python/site-packages'
            m.write(site/'extra-path.pth', (str(user)+'\n').encode())
            refresh_site(m, site)
            for ctx in ('service','direct'):
                add_context(m, ctx, user)
            with self.assertRaises(ValueError):
                check(m)

    def test_isolated_s3_plain_user_site(self):
        with fixture() as m:
            site = m.s3/'lib/python3.14/site-packages'
            user = m.user/'Library/Python/3.14/lib/python/site-packages'
            m.write(site/'extra-path.pth', (str(user)+'\n').encode())
            refresh_site(m, site)
            add_context(m, 's3', user)
            with self.assertRaises(ValueError):
                check(m)

    def test_early_distutils_only_in_later_certifi(self):
        with fixture() as m:
            move_module(m, 'pipenv', '_distutils_hack', m.cert/'_distutils_hack/__init__.py')
            with self.assertRaises(ValueError):
                check(m)

    def test_plain_append_does_not_process_nested_pth(self):
        with fixture() as m:
            a = m.top/'extra-a'; b = m.top/'extra-b'
            a.mkdir(); b.mkdir()
            m.write(m.psite/'extra-path.pth', (str(a)+'\n').encode())
            m.write(a/'nested.pth', (str(b)+'\n').encode())
            refresh_site(m, m.psite)
            m.inventory(a); m.inventory(b)
            add_context(m, 'pipenv', a, b)
            move_module(m, 'pipenv', 'pipenv', b/'pipenv/__init__.py')
            with self.assertRaises(ValueError):
                check(m)

    def test_wrapper_wrong_shebang(self):
        with fixture() as m:
            wrapper = Path(m.pins['pipenv']['resolved'])
            wrapper.write_bytes(b'#!/wrong/python\n# inert\n')
            m.pins['pipenv']['sha256'] = sha(wrapper)
            with self.assertRaises(ValueError):
                check(m)

    def test_wrapper_no_shebang(self):
        with fixture() as m:
            wrapper = Path(m.pins['pipenv']['resolved'])
            wrapper.write_bytes(b'# inert, no interpreter\n')
            m.pins['pipenv']['sha256'] = sha(wrapper)
            with self.assertRaises(ValueError):
                check(m)

    def test_isolated_plain_path_inside_venv(self):
        with fixture() as m:
            site = m.service/'lib/python3.14/site-packages'
            target = m.service/'approved-extra'; target.mkdir()
            m.write(site/'extra-path.pth', (str(target)+'\n').encode())
            refresh_site(m, site)
            m.inventory(target)
            for ctx in ('service','direct'):
                add_context(m, ctx, target)
            check(m)

    def test_wrapper_plain_path_positive(self):
        with fixture() as m:
            target = m.top/'approved-extra'; target.mkdir()
            m.write(m.psite/'extra-path.pth', (str(target)+'\n').encode())
            refresh_site(m, m.psite)
            m.inventory(target)
            add_context(m, 'pipenv', target)
            check(m)

    def test_plain_bom_path_positive(self):
        with fixture() as m:
            target = m.top/'approved-extra'; target.mkdir()
            m.write(m.psite/'extra-path.pth', b'\xef\xbb\xbf'+(str(target)+'\n').encode())
            refresh_site(m, m.psite)
            m.inventory(target)
            add_context(m, 'pipenv', target)
            check(m)


    def test_invalid_pth_encoding(self):
        with fixture() as m:
            m.write(m.psite/'invalid.pth', b'\xffimport sys\n')
            refresh_site(m, m.psite)
            with self.assertRaisesRegex(ValueError, 'unsupported .pth encoding'):
                check(m)

    def test_plain_append_inert_nested_pth_not_processed(self):
        with fixture() as m:
            a = m.top/'plain-a'; b = m.top/'not-added-b'; a.mkdir(); b.mkdir()
            m.write(m.psite/'extra-path.pth', (str(a)+'\n').encode())
            m.write(a/'nested.pth', (str(b)+'\n').encode())
            refresh_site(m, m.psite); m.inventory(a)
            add_context(m, 'pipenv', a)
            # B and its selectors are not reachable merely because A was appended.
            check(m)

    def test_distutils_reachable_by_earlier_plain_append(self):
        with fixture() as m:
            a = m.top/'early-source'; a.mkdir()
            m.write(m.psite/'00-path.pth', (str(a)+'\n').encode())
            refresh_site(m, m.psite); m.inventory(a); add_context(m, 'pipenv', a)
            move_module(m, 'pipenv', '_distutils_hack', a/'_distutils_hack/__init__.py')
            check(m)

    def test_distutils_unreachable_until_later_plain_append(self):
        with fixture() as m:
            a = m.top/'late-source'; a.mkdir()
            m.write(m.psite/'zz-path.pth', (str(a)+'\n').encode())
            refresh_site(m, m.psite); m.inventory(a); add_context(m, 'pipenv', a)
            move_module(m, 'pipenv', '_distutils_hack', a/'_distutils_hack/__init__.py')
            with self.assertRaisesRegex(ValueError, 'required stage'):
                check(m)

    def test_global_rewrite_different_physical_root(self):
        with fixture() as m:
            global_site = m.brew/'lib/python3.14/site-packages'
            global_site.unlink(); global_site.mkdir(); m.inventory(global_site)
            with self.assertRaisesRegex(ValueError, 'rewrite changes physical root'):
                check(m)


@unittest.skipUnless(MODE == 'FULL_MODULE', 'requires the exact complete module package')
class IntegratedPins(unittest.TestCase):
    """Real verify_pins path (only Git lookup mocked); no product execution."""
    def setUp(self):
        for target in ('subprocess.Popen', 'socket.socket'):
            p=patch(target, side_effect=AssertionError('foreign execution prohibited'))
            p.start(); self.addCleanup(p.stop)

    def prepare(self,m):
        prepared=m.top/'prepared'; tools=m.top/'fake-tools'
        for role in ('base_python','service_python','s3_python','pipenv','pipenv_interpreter'):
            Path(m.pins[role]['resolved']).chmod(0o700)
        for role in ('go','git','product_git'):
            p=m.write(tools/role,b'INERT TOOL\n'); p.chmod(0o700)
            m.paths[role]=p
            m.pins[role]={'path':str(p),'resolved':str(p),'sha256':sha(p)}
        m.inputs['pins']=m.pins
        (prepared/'workspace/go-project').mkdir(parents=True)
        tool=m.write(prepared/'private/mvp-exec-tools.json',json.dumps({'executables':{'python':str(m.paths['service_python']),'pipenv':str(m.paths['pipenv']),'go':str(m.paths['go'])}}).encode())
        expected=m.write(prepared/'workspace/py-direct/expected-venv.json',json.dumps({'prefix':str(m.service),'invocation':str(m.paths['service_python'])}).encode())
        m.inputs.update(tools_sha256=sha(tool),expected_venv_sha256=sha(expected))
        syscfg=str(tools.parent/'etc/gitconfig')
        config_paths={str(p) for p in (m.user/'.gitconfig',m.user/'.config/git/config',Path('/etc/gitconfig'),Path('/usr/local/etc/gitconfig'),Path('/opt/homebrew/etc/gitconfig'),prepared/'source/.git/config',Path(syscfg))}
        m.inputs.update(git_system_configs={'git':syscfg,'product_git':syscfg},git_configs={name:NS['hash_file'](Path(name)) if os.path.lexists(name) else None for name in config_paths})
        return prepared

    def verify(self,m,prepared):
        with patch.dict(os.environ,{'HOME':str(m.user),'PATH':str(m.paths['git'].parent)},clear=True),patch.object(NS['shutil'],'which',side_effect=lambda name,path=None:str(m.paths['product_git' if path is not None else 'git'])):
            return NS['verify_pins'](m.inputs,prepared)

    def test_actual_verify_pins_legal_profile(self):
        with fixture(integrated=True) as m:
            prepared=self.prepare(m)
            self.assertEqual(self.verify(m,prepared),m.paths)

    def test_actual_verify_pins_no_shebang(self):
        with fixture(integrated=True) as m:
            prepared=self.prepare(m)
            p=m.paths['pipenv'];p.write_bytes(b'INERT NO SHEBANG\n');m.pins['pipenv']['sha256']=sha(p)
            with self.assertRaisesRegex(ValueError,'exact absolute Python shebang'):
                self.verify(m,prepared)

    def test_actual_verify_pins_wrong_shebang(self):
        with fixture(integrated=True) as m:
            prepared=self.prepare(m)
            p=m.paths['pipenv'];p.write_bytes(b'#!/wrong/python\n');m.pins['pipenv']['sha256']=sha(p)
            with self.assertRaisesRegex(ValueError,'unbound Pipenv interpreter'):
                self.verify(m,prepared)

    def test_actual_verify_pins_late_selector_drift(self):
        with fixture(integrated=True) as m:
            prepared=self.prepare(m); self.verify(m,prepared)
            m.write(m.psite/'new.pth',b'import sys\n')
            with self.assertRaises(ValueError): self.verify(m,prepared)


    # Model CPython 3.14's user-site eligibility without changing actual
    # OS credentials or executing any selected interpreter or .pth code.
    def user_site_only(self, m):
        root = m.user/'Library/Python/3.14/lib/python/site-packages'
        move_module(m, 'pipenv', 'pipenv', root/'pipenv/__init__.py')
        return self.prepare(m)

    def test_actual_pipenv_user_site_equal_ids(self):
        with fixture(integrated=True) as m:
            prepared = self.user_site_only(m)
            with patch('os.getgid', return_value=1001), patch('os.getegid', return_value=1001):
                self.assertEqual(self.verify(m,prepared),m.paths)

    def test_actual_pipenv_user_site_unequal_gid(self):
        with fixture(integrated=True) as m:
            prepared = self.user_site_only(m)
            with patch('os.getgid', return_value=1001), patch('os.getegid', return_value=1002):
                with self.assertRaisesRegex(ValueError,'matching nonroot UID/GID'):
                    self.verify(m,prepared)

    def test_actual_pipenv_user_site_gid_drift(self):
        with fixture(integrated=True) as m:
            prepared = self.user_site_only(m)
            with patch('os.getgid', return_value=1001), patch('os.getegid', return_value=1001):
                self.assertEqual(self.verify(m,prepared),m.paths)
            with patch('os.getgid', return_value=1001), patch('os.getegid', return_value=1002):
                with self.assertRaisesRegex(ValueError,'matching nonroot UID/GID'):
                    self.verify(m,prepared)

    def test_actual_pipenv_user_site_unequal_uid(self):
        with fixture(integrated=True) as m:
            prepared = self.user_site_only(m)
            with patch('os.getuid', return_value=os.geteuid()+1):
                with self.assertRaisesRegex(ValueError,'matching nonroot UID/GID'):
                    self.verify(m,prepared)

    def test_actual_pipenv_privileged_launch_bits(self):
        # Inert file mode only; never execute the files or change any ID.
        for role in ('base_python','pipenv'):
            for bit in (0o4000,0o2000):
                with self.subTest(role=role,bit=bit), fixture(integrated=True) as m:
                    prepared = self.prepare(m)
                    target = Path(m.pins[role]['resolved'])
                    target.chmod(0o700 | bit)
                    with self.assertRaisesRegex(ValueError,'privilege-changing startup executable'):
                        self.verify(m,prepared)


if __name__=='__main__':
    unittest.main(verbosity=2)
