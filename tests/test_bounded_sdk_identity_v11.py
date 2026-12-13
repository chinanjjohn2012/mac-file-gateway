"""V1.1 SDK identity and original phase-chain T0, entirely synthetic.

No installed MCP import, real Gateway, socket, subprocess, native or host
preparation. The existing runner independently traps process/network events.
"""
import copy
from email.parser import Parser
import hashlib
import importlib.metadata
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch, Mock

import repeatable_dev_control as c
import repeatable_dev_local as l
import repeatable_dev_workflow as w


class SDKIdentityTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        self.prepared=self.root/'prepared';self.prepared.mkdir(mode=0o700)
        self.pkg=self.root/'controller';self.pkg.mkdir(mode=0o700)
        self.scope=l.InstalledInputScope(self.prepared,self.pkg)
        self.site=self.root/'venv/lib/python/site-packages'
        self.site.mkdir(parents=True)
        self.meta=self.site/'mcp-2.3.0.dist-info/METADATA'
        self.meta.parent.mkdir()
        self.meta.write_bytes(b'Metadata-Version: 2.1\nName: mcp\nVersion: 2.3.0\n\n')
        self.objects={role:role.split(':')[0] for role in l.SDK_ROLES}
        self.paths={}
        for name in l.SDK_API_MODULES:
            stem=self.site.joinpath(*name.split('.'))
            path=(stem/'__init__.py') if name in ('mcp','httpx2','mcp.server.mcpserver') else stem.with_suffix('.py')
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_text('# inert selected source\n',encoding='ascii')
            self.paths[name]=path
        def pin(path):
            return {'path':str(path),'resolved':str(path),'sha256':hashlib.sha256(path.read_bytes()).hexdigest()}
        self.inputs={'pins':{'mcp':pin(self.paths['mcp']),'httpx2':pin(self.paths['httpx2']),
                            'service_python':{'path':str(self.root/'venv/bin/python')}},
                     'package_sha256':'a'*64}
        self.expected=l.collect_sdk_identity(self.inputs,self.scope,self.objects)
        self.inputs['sdk_identity']=self.expected
        self.adapter=types.SimpleNamespace(inputs=self.inputs,prepared=self.prepared,
                                           package_root=self.pkg,bundle_path=None)

    def sample(self,used=False):
        return {'identity_sha256':c.digest(self.expected),'name':'mcp','version':'2.3.0',
                'metadata':copy.deepcopy(self.expected['metadata']),
                'loaded':copy.deepcopy(self.expected['modules']) if used else {},
                'objects':copy.deepcopy(self.objects) if used else {}}

    def fake_loaded(self):
        modules={}
        for name,path in self.paths.items():
            mod=types.ModuleType(name)
            mod.__file__=str(path);mod.__spec__=types.SimpleNamespace(origin=str(path))
            for role in l.SDK_ROLES:
                public,attr=role.split(':',1)
                if public!=name or '.' in attr:
                    continue
                if attr=='streamable_http_client':
                    exec(compile('from contextlib import asynccontextmanager\n@asynccontextmanager\nasync def streamable_http_client():\n    yield None\n',str(path),'exec'),mod.__dict__)
                else:
                    methods=sorted(k.split('.')[-1] for k in l.SDK_OBJECTS[public] if k.startswith(attr+'.'))
                    body=''.join('    def '+m+'(self): return None\n' for m in methods) or '    pass\n'
                    exec(compile('class '+attr+':\n'+body,str(path),'exec'),mod.__dict__)
            modules[name]=mod
        multi=types.ModuleType('gateway.mcp_multi')
        transport=types.ModuleType('gateway.mcp_transport')
        for obj,mod,names in (
            (multi,'mcp.server.mcpserver',('MCPServer','Context')),
            (multi,'mcp.server.mcpserver.exceptions',('ToolError',)),
            (multi,'mcp.types',('CallToolResult','TextContent','ToolAnnotations')),
            (transport,'mcp.server.mcpserver',('MCPServer',)),
            (transport,'mcp.server.transport_security',('TransportSecuritySettings',))):
            for name in names:setattr(obj,name,getattr(modules[mod],name))
        multi.StrictWorkspaceMCP=type('StrictWorkspaceMCP',(multi.MCPServer,),{})
        modules['gateway.mcp_multi']=multi;modules['gateway.mcp_transport']=transport
        refs={'mcp.client.session:ClientSession':modules['mcp.client.session'].ClientSession,
              'mcp.client.streamable_http:streamable_http_client':modules['mcp.client.streamable_http'].streamable_http_client,
              'httpx2:AsyncClient':modules['httpx2'].AsyncClient}
        return modules,refs

    def fake_dist(self):
        rows=[self.meta.relative_to(self.site)]+[
            p.relative_to(self.site) for n,p in self.paths.items() if n=='mcp' or n.startswith('mcp.')]
        return types.SimpleNamespace(version='2.3.0',
            metadata=Parser().parsestr('Name: mcp\nVersion: 2.3.0\n\n'),
            files=rows,locate_file=lambda p:self.site/p)

    def phase(self,phase='SIX',start=None,path=None):
        if start is None:
            path=self.root/'sdk1';path.mkdir(mode=0o700)
            pre={'inputs':self.inputs,'inputs_sha256':c.digest(self.inputs),
                 'sdk_preflight':self.expected,'reconciled':{},'prior_outputs':{}}
            start={'run_id':'sdk1','session_sha256':'b'*64,'started_epoch':100,
                   'expires_epoch':200,'inputs_sha256':c.digest(self.inputs),
                   'preflight_sha256':c.digest(pre),'prior_effects_sha256':c.digest({})}
            c.save(path/'preflight.json',{'binding':c.run_binding(start),'raw':pre})
        binding=c.run_binding(start);tag=phase.lower()
        entry={'binding':binding,'setup_sha256':'c'*64}
        c.save(path/(tag+'-entry.json'),entry)
        c.save(path/(tag+'-dispatch.json'),{'binding':binding,'phase':phase,
            'parent_pid':1,'entry_sha256':c.digest(entry),'phase_begin':10.0,'until':20.0})
        c.save(path/(tag+'-worker-start.json'),{'binding':binding,'raw':{'pid':2,'phase':phase}})
        c.save(path/(tag+'-process.json'),{'binding':binding,'raw':{'returncode':0}})
        for name in (('client-start.json','client-terminal.json') if phase=='SIX' else ('mixed-start.json','mixed-terminal.json')):
            c.save(path/name,{'binding':binding,'raw':{'fixture':name}})
        prev=None
        for i,stage in enumerate(('START','PRE_USE','END') if phase=='SIX' else ('START','END')):
            value=l.sdk_phase_envelope(path,start,phase,stage,prev,self.sample(phase=='SIX' and stage!='START'),
                                       2,11_000_000_000+i,110+i)
            c.save(path/l.sdk_phase_record_name(phase,stage),value)
            prev=c.digest(value)
        return path,start

    def replace_record(self,path,change):
        row=c.read(path);change(row);path.unlink();c.save(path,row)

    def test_selected_binding_matches_original_entry(self):
        self.assertEqual(l.verify_sdk_files(self.inputs,self.scope,required=True),self.expected)

    def test_metadata_version_and_hash_drift(self):
        self.meta.write_bytes(b'Name: mcp\nVersion: 2.3.1\n\n')
        with self.assertRaises(ValueError):l.verify_sdk_files(self.inputs,self.scope)
        inputs=dict(self.inputs);inputs.pop('sdk_identity')
        with self.assertRaises(ValueError):l.collect_sdk_identity(inputs,self.scope,self.objects)

    def test_duplicate_metadata_refused(self):
        duplicate=self.site/'mcp-2.3.1.dist-info';duplicate.mkdir()
        with self.assertRaises(ValueError):l.verify_sdk_files(self.inputs,self.scope)

    def test_unrelated_distribution_not_ambiguous(self):
        (self.site/'mcp_helper-1.0.dist-info').mkdir()
        self.assertEqual(l.verify_sdk_files(self.inputs,self.scope),self.expected)

    def test_module_bytes_and_shadow_drift(self):
        path=self.paths['mcp.types'];path.write_bytes(b'# changed\n')
        with self.assertRaises(ValueError):l.verify_sdk_files(self.inputs,self.scope)

    def test_missing_new_profile_refused_legacy_not_promoted(self):
        legacy=dict(self.inputs);legacy.pop('sdk_identity')
        self.assertIsNone(l.sdk_input_shape(legacy))
        with self.assertRaises(ValueError):l.sdk_input_shape(legacy,required=True)
        bad=copy.deepcopy(self.inputs);bad['sdk_identity']['profile']='old'
        with self.assertRaises(ValueError):l.sdk_input_shape(bad)

    def test_authority_binds_identity_and_design(self):
        auth={'bounded_acceptance_design':l.SDK_DESIGN,'sdk_identity_sha256':c.digest(self.expected)}
        bundle={'inputs':self.inputs,'owner':dict(auth),'qualification':dict(auth)}
        self.assertEqual(l.verify_sdk_authority(bundle,required=True),self.expected)
        bundle['qualification']['sdk_identity_sha256']='f'*64
        with self.assertRaises(ValueError):l.verify_sdk_authority(bundle,required=True)

    def test_missing_or_extra_role_refused(self):
        bad=copy.deepcopy(self.inputs);bad['sdk_identity']['objects'].pop(next(iter(self.objects)))
        with self.assertRaises(ValueError):l.sdk_input_shape(bad)
        bad=copy.deepcopy(self.inputs);bad['sdk_identity']['modules']['mcp.unrelated']=bad['sdk_identity']['modules']['mcp']
        with self.assertRaises(ValueError):l.sdk_input_shape(bad)

    def test_selected_runtime_not_loaded_grade(self):
        with patch('importlib.metadata.distributions',return_value=[self.fake_dist()]):
            sample=l.sdk_runtime_sample(self.adapter)
            l.verify_sdk_sample(self.inputs,sample,used=False)
            with self.assertRaises(ValueError):l.verify_sdk_sample(self.inputs,sample,used=True)

    def test_actual_mock_sdk_client_server_aliases(self):
        modules,refs=self.fake_loaded()
        with patch.dict(sys.modules,modules),patch('importlib.metadata.distributions',return_value=[self.fake_dist()]):
            sample=l.sdk_runtime_sample(self.adapter,before_use=True,actual_objects=refs)
            self.assertEqual(sample,self.sample(True))
            l.verify_sdk_sample(self.inputs,sample,used=True)

    def test_duplicate_actual_distribution_refused(self):
        with patch('importlib.metadata.distributions',return_value=[self.fake_dist(),self.fake_dist()]):
            with self.assertRaises(ValueError):l.sdk_runtime_sample(self.adapter)

    def test_actual_distribution_membership_refused(self):
        d=self.fake_dist();d.files=d.files[:-1]
        with patch('importlib.metadata.distributions',return_value=[d]):
            with self.assertRaises(ValueError):l.sdk_runtime_sample(self.adapter)

    def test_loaded_module_origin_refused(self):
        modules,refs=self.fake_loaded();modules['mcp.types'].__spec__.origin=str(self.paths['mcp'])
        with patch.dict(sys.modules,modules),patch('importlib.metadata.distributions',return_value=[self.fake_dist()]):
            with self.assertRaises(ValueError):l.sdk_runtime_sample(self.adapter,before_use=True,actual_objects=refs)

    def test_wrong_actual_alias_refused(self):
        modules,refs=self.fake_loaded();refs['mcp.client.session:ClientSession']=object()
        with patch.dict(sys.modules,modules),patch('importlib.metadata.distributions',return_value=[self.fake_dist()]):
            with self.assertRaises(ValueError):l.sdk_runtime_sample(self.adapter,before_use=True,actual_objects=refs)

    def test_phase_chain_and_same_run_mixed_predecessor(self):
        path,start=self.phase()
        six=l.verify_sdk_phase_records(path,start,'SIX')
        self.assertEqual(len(six),3)
        self.phase('MIXED',start,path)
        mixed=l.verify_sdk_phase_records(path,start,'MIXED')
        self.assertEqual(len(mixed),2)
        self.assertEqual(c.read(path/'mixed-sdk-start.json')['raw']['six_sdk_predecessor_sha256'],c.digest(six))

    def test_missing_pre_use_or_end_refuses_phase(self):
        path,start=self.phase()
        (path/'six-sdk-pre-use.json').unlink()
        with self.assertRaises((OSError,ValueError)):l.verify_sdk_phase_records(path,start,'SIX')

    def test_wrong_run_or_time_refused(self):
        path,start=self.phase()
        self.replace_record(path/'six-sdk-end.json',lambda r:r['raw'].__setitem__('pid',9))
        with self.assertRaises(ValueError):l.verify_sdk_phase_records(path,start,'SIX')

    def test_receipt_drift_refuses_end(self):
        path,start=self.phase()
        self.replace_record(path/'client-terminal.json',lambda r:r['raw'].__setitem__('fixture','changed'))
        with self.assertRaises(ValueError):l.verify_sdk_phase_records(path,start,'SIX')

    def test_worker_failed_refuses_phase(self):
        path,start=self.phase()
        self.replace_record(path/'six-process.json',lambda r:r['raw'].__setitem__('returncode',1))
        with self.assertRaises(ValueError):l.verify_sdk_phase_records(path,start,'SIX')

    def test_preflight_requires_original_actual_sdk_sample(self):
        pre={'inputs_sha256':c.digest(self.inputs),'inputs':self.inputs,'sdk_preflight':self.expected,
             'host_sha256':'1'*64,'qualification_sha256':'2'*64,'owner_decision_sha256':'3'*64,
             'legacy_effects_sha256':'4'*64,'live_checks_sha256':'5'*64,'prior_outputs':{},'reconciled':{}}
        session={k:pre[k] for k in ('inputs_sha256','host_sha256','qualification_sha256','owner_decision_sha256')}
        self.assertEqual(w.bound_preflight(pre,session,{}),c.digest(pre))
        pre.pop('sdk_preflight')
        with self.assertRaises(ValueError):w.bound_preflight(pre,session,{})

    def test_seal_cannot_ignore_required_sdk_sidecars(self):
        path,start=self.phase()
        control=types.SimpleNamespace(path=path,start=start,phase='SIX',
                                      binding=lambda:c.run_binding(start),reserve=lambda _:None)
        control.verify_prospective_sdk_seal=lambda raw:c.Run.verify_prospective_sdk_seal(control,raw)
        value={'binding':control.binding(),'raw':{'phase':'SIX','terminal':'FAILED','files':{}}}
        with patch.object(c,'child_role_inputs',return_value=self.inputs),patch.object(c,'save') as save:
            with self.assertRaises(ValueError):c.Run.seal_proof(control,value)
            save.assert_not_called()

    def test_missing_sdk_phase_cannot_advance_mixed(self):
        path,start=self.phase();(path/'six-sdk-end.json').unlink()
        binding=c.run_binding(start)
        self.replace_record(path/'client-terminal.json',lambda r:r['raw'].update(
            terminal='COMPLETED',observed_success_count=18,listener_stopped=True))
        hashes={name:'d'*64 for name in c.SIX_FILES}
        control=types.SimpleNamespace(path=path,start=start,phase='SIX',binding=lambda:binding,
                                      reserve=lambda _:None,six_hashes=lambda:hashes)
        with patch.object(c,'qualified_phase_role_hashes'),patch.object(c,'child_role_inputs',return_value=self.inputs),patch.object(c,'save') as save:
            with self.assertRaises((OSError,ValueError)):c.Run.advance(control,'MIXED',{'binding':binding,'six_hashes':hashes})
            save.assert_not_called()


    def test_prospective_sdk_profile_cannot_allocate_unbound_run(self):
        # Exact original controller path; no native calls, no forged history.
        # Old V1.1 session has the selected SDK profile but no one-use binding.
        from test_repeatable_dev_workflow import WorkflowTests
        b=WorkflowTests('test_repeat_success_with_fresh_layout_and_preserved_output')
        b.setUp();self.addCleanup(b.doCleanups)
        b.inputs.update(self.inputs)
        b.session['inputs_sha256']=c.digest(b.inputs)
        pre=dict(b.live,inputs=b.inputs,inputs_sha256=c.digest(b.inputs),
                 sdk_preflight=self.expected)
        before=(b.coord/c.JOURNAL).read_bytes()
        with self.assertRaises(ValueError):
            with c.new_run(b.coord,b.session,'unapproved-id',{},c.digest(b.inputs),
                           c.digest(pre),preflight_value=pre,
                           verify_current=lambda:c.digest(pre)):
                self.fail('unbound prospective grant allocated START')
        self.assertEqual((b.coord/c.JOURNAL).read_bytes(),before)
        self.assertEqual(list((b.coord/'runs').iterdir()),[])


if __name__=='__main__':
    unittest.main()
