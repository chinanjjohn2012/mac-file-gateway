"""Synthetic session and profile binding tests; never launches a child."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
DESIGN = '48fb9e2c4b9a092be780c2f0f829c7c821c3340e'
OLD_DESIGN = '31e70613fc5411aa7278d4df21e4be60ef0c9cf3'
HEAD = '033827f02aa63ea39bac962bab80d17d58760caa'
TREE = '102cdd23d1fdaf2889761fd146cde67c9f851965'
CONSTRUCTOR_PATCH = "        c.require(self.session.get('design')==c.DESIGN, 'source/contract mismatch')\n        self.bundle_sha=bundle_sha\n"
IMMUTABLE_PATCH = "        c.require(c.digest(self.bundle)==self.bundle_sha and self.inputs is self.bundle['inputs']\n                  and self.session is self.bundle['session'] and c.digest(self.inputs)==self.session['inputs_sha256'],\n                  'private input/session envelope drift')\n"

def require(ok, reason):
    if not ok: raise ValueError(reason)

def digest(value):
    return hashlib.sha256((json.dumps(value,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False)+'\n').encode('ascii')).hexdigest()

def load():
    package=os.environ.get('FIX004_PACKAGE') or str(HERE.parent/'package')
    if (Path(package)/'repeatable_dev_local.py').is_file():
        sys.path.insert(0,package)
        import repeatable_dev_control as c
        import repeatable_dev_local as local
        return c,vars(local),'FULL_MODULE'
    ns={'DESIGN':DESIGN,'HEAD':HEAD,'TREE':TREE,'os':os,'require':require,'digest':digest,
        'is_digest':lambda x:type(x) is str and re.fullmatch('[0-9a-f]{64}',x) is not None,
        'domain_identity':lambda p:[123,456]}
    p=HERE/'session_excerpt.py';raw=p.read_bytes()
    assert hashlib.sha256(raw).hexdigest()=='d10c36df8e92875d7a89009875f4cb1977e47e9cb6fbc7633e95b0ad6d0197b7'
    exec(compile(raw,str(p),'exec'),ns)
    c=SimpleNamespace(**ns)
    p=HERE/'adapter_excerpt.py';raw=p.read_bytes()
    assert hashlib.sha256(raw).hexdigest()=='7b3db64f4e2ebb3e4e5cd3e9aea5a67a6cf4d9befeaf6e22e50adc0f5423bbf8'
    source=raw.decode();anchor='        self.note=None; self.paths=None; self.control=None; self.package_check=None\n'
    assert source.count(anchor)==1
    source=source.replace(anchor,CONSTRUCTOR_PATCH+anchor)
    anchor='    def check_immutable(self):\n';assert source.count(anchor)==1
    source=source.replace(anchor,anchor+IMMUTABLE_PATCH)
    local={'c':c,'time':time,'shutil':SimpleNamespace(disk_usage=lambda p:SimpleNamespace(free=2**40))}
    exec(compile(source,str(p),'exec'),local)
    return c,local,'EXACT_CHANGED_ADAPTER_AND_SESSION_EXCERPTS'

c,LOCAL,MODE=load()
print('T0_SCOPE='+MODE,flush=True)

class TestBinding(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=Path.home());self.addCleanup(self.temp.cleanup)
        self.prepared=Path(self.temp.name).resolve();self.coord=self.prepared/'rev15-control'
        self.coord.mkdir(mode=0o700)
        self.identity=[123,456]
        self.host={'synthetic':'host'};self.package='a'*64
        self.legacy={'disposition':'VERIFIED_PRE_NATIVE_NO_INIT','evidence_refs':['synthetic'],'initial_outputs':{},'inventory':{}}
        self.inputs={'prepared_root':str(self.prepared),'package_sha256':self.package,'legacy_sha256':digest(self.legacy),
                     'trusted_toolchain':__import__('test_repeatable_local').trusted_profile(),'path_env':'/usr/bin',
                     'minimum_free_bytes':2**30,'source_manifest_sha256':'b'*64,'tools_sha256':'c'*64,'expected_venv_sha256':'c'*64}
        self.q={'design':DESIGN,'head':HEAD,'tree':TREE,'package_sha256':self.package,'inputs_sha256':digest(self.inputs),
                'standards':'https://github.com/chinanjjohn2012/mac-file-gateway/pull/119#pullrequestreview-1',
                'spec':'https://github.com/chinanjjohn2012/mac-file-gateway/pull/119#pullrequestreview-2'}
        self.owner={'decision':'APPROVED_LOCAL_DEV_REPEATABLE_SESSION','risk_accepted':True,'inputs_sha256':digest(self.inputs),
                    'host_sha256':digest(self.host),'expires_epoch':int(time.time())+1800,'qualification_sha256':digest(self.q),
                    'approval_ref':'https://github.com/chinanjjohn2012/mac-file-gateway/pull/119#issuecomment-1',
                    'trusted_toolchain_sha256':digest(self.inputs['trusted_toolchain'])}
        self.session={'design':DESIGN,'head':HEAD,'tree':TREE,'uid':os.geteuid(),'host_sha256':digest(self.host),
                      'coordinator':str(self.coord),'coordinator_identity':self.identity,'inputs_sha256':digest(self.inputs),
                      'qualification_sha256':digest(self.q),'owner_decision_sha256':digest(self.owner),'expires_epoch':self.owner['expires_epoch'],'risk_accepted':True}
        self.bundle={'session':self.session,'inputs':self.inputs,'owner':self.owner,'qualification':self.q,'legacy':self.legacy}
        self.calls=[]
        self.addCleanup(patch.stopall)
        if MODE=='FULL_MODULE':patch.object(c,'domain_identity',lambda p:self.identity).start()
        patch.dict(LOCAL,{'host_identity':lambda:self.host,'check_environment':lambda x:None,
                          'legacy_inventory':lambda p:{},'verify_source':lambda p:'b'*64,
                          'verify_pins':lambda *a:self.calls.append('verify_pins') or {},'hash_file':lambda *a:'c'*64}).start()
    def adapter(self):return LOCAL['LocalAdapter'](self.prepared,self.coord,self.bundle,digest(self.bundle),self.prepared,self.package)
    def test_current_design_and_same_coordinator(self):
        self.assertEqual(c.DESIGN,DESIGN);self.assertEqual(c.valid_session(self.session,self.coord,int(time.time())),digest(self.session))
        self.adapter().check_immutable();self.assertEqual(self.calls,['verify_pins'])
    def test_missing_explicit_trust_consent_refuses(self):
        self.owner.pop('trusted_toolchain_sha256')
        self.session['owner_decision_sha256']=digest(self.owner)
        with self.assertRaisesRegex(ValueError,'actual trusted toolchain consent missing'):
            self.adapter()

    def test_old_session_refused(self):
        self.session['design']=OLD_DESIGN
        with self.assertRaisesRegex(ValueError,'source/contract mismatch'):self.adapter()
        with self.assertRaisesRegex(ValueError,'source/contract mismatch'):c.valid_session(self.session,self.coord,int(time.time()))
        self.assertEqual(self.calls,[])
    def test_profile_drift_after_confirmation(self):
        a=self.adapter();a.check_immutable();self.inputs['trusted_toolchain']['note']='drift'
        with self.assertRaisesRegex(ValueError,'private input/session envelope drift'):a.check_immutable()
        self.assertEqual(self.calls,['verify_pins'])
    def test_replaced_adapter_inputs(self):
        a=self.adapter();a.inputs=dict(self.inputs)
        with self.assertRaisesRegex(ValueError,'private input/session envelope drift'):a.check_immutable()
        self.assertEqual(self.calls,[])
    def test_qualification_drift(self):
        a=self.adapter();self.q['design']=OLD_DESIGN
        with self.assertRaisesRegex(ValueError,'private input/session envelope drift'):a.check_immutable()
        self.assertEqual(self.calls,[])
    def test_profile_rehash_does_not_reuse_old_qualification(self):
        self.inputs['trusted_toolchain']['note']='changed factual trusted installation context';self.session['inputs_sha256']=digest(self.inputs)
        self.owner['inputs_sha256']=digest(self.inputs);self.owner['trusted_toolchain_sha256']=digest(self.inputs['trusted_toolchain']);self.session['owner_decision_sha256']=digest(self.owner)
        with self.assertRaisesRegex(ValueError,'actual consolidated qualification'):self.adapter()
        self.assertEqual(self.calls,[])

if __name__=='__main__':unittest.main(verbosity=2)
