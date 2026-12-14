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
    def setUp(self, site_name='site-packages'):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        self.prepared=self.root/'prepared';self.prepared.mkdir(mode=0o700)
        self.pkg=self.root/'controller';self.pkg.mkdir(mode=0o700)
        self.scope=l.InstalledInputScope(self.prepared,self.pkg)
        self.site=self.root/'venv/lib/python'/site_name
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

    def grant(self,run_id='sdk1',approval=501):
        return {'design':l.SDK_DESIGN,'run_id':run_id,
                'approval_ref':l.H1_PR_URL+'#issuecomment-'+str(approval)}

    def sample(self,used=False):
        return {'identity_sha256':c.digest(self.expected),'name':'mcp','version':'2.3.0',
                'metadata':copy.deepcopy(self.expected['metadata']),
                'loaded':copy.deepcopy(self.expected['modules']) if used else {},
                'objects':copy.deepcopy(self.objects) if used else {},
                **({'types_metadata':copy.deepcopy(self.expected['types_metadata'])}
                   if 'types_metadata' in self.expected else {})}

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
            grant=self.grant()
            pre={'inputs':self.inputs,'inputs_sha256':c.digest(self.inputs),
                 'sdk_preflight':self.expected,'one_use':grant,'reconciled':{},'prior_outputs':{}}
            start={'run_id':'sdk1','session_sha256':'b'*64,'one_use':grant,'started_epoch':100,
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

    def split_layout_inputs(self):
        # Exact relevant v2.3.0 export topology, synthetic bytes only.
        self.paths['mcp.types'].write_text('from mcp_types import *\n')
        self.paths['mcp.client.session'].write_text(
            'from typing import overload\nclass ClientSession:\n'
            '    @overload\n    async def call_tool(self, name: str): ...\n'
            '    @overload\n    async def call_tool(self, name: int): ...\n'
            '    async def call_tool(self, name): return None\n')
        for name, rel, source in (
            ('mcp_types','mcp_types/__init__.py','from mcp_types._types import CallToolResult, TextContent, ToolAnnotations\n'),
            ('mcp_types._types','mcp_types/_types.py','class CallToolResult: pass\nclass TextContent: pass\nclass ToolAnnotations: pass\n'),
            ('httpx2._client','httpx2/_client.py','class AsyncClient:\n    def __init__(self): pass\n')):
            p=self.site/rel;p.parent.mkdir(parents=True,exist_ok=True)
            p.write_text(source);self.paths[name]=p
        self.paths['httpx2'].write_text('from ._client import *\n__all__=["AsyncClient"]\nfor name in __all__: setattr(locals()[name],"__module__","httpx2")\n')
        self.types_meta=self.site/'mcp_types-2.3.0.dist-info/METADATA'
        self.types_meta.parent.mkdir()
        self.types_meta.write_bytes(b'Metadata-Version: 2.1\nName: mcp-types\nVersion: 2.3.0\n\n')
        inputs=copy.deepcopy(self.inputs);inputs.pop('sdk_identity')
        inputs['pins']['httpx2']['sha256']=hashlib.sha256(self.paths['httpx2'].read_bytes()).hexdigest()
        objects=dict(self.objects)
        for role in objects:
            if role.startswith('mcp.types:'):
                objects[role]='mcp_types._types'
        return inputs,objects

    def test_official_split_types_layout_collects_exact_definitions(self):
        inputs,objects=self.split_layout_inputs()
        value=l.collect_sdk_identity(inputs,self.scope,objects)
        self.assertEqual(value['objects'],objects)
        self.assertEqual(set(value['modules']),l.SDK_API_MODULES|{'mcp_types','mcp_types._types','httpx2._client'})
        self.assertEqual(value['types_metadata']['path'],str(self.types_meta))
        self.assertEqual(l.verify_sdk_files(dict(inputs,sdk_identity=value),self.scope,required=True),value)

    def activate_split_layout(self):
        self.inputs,self.objects=self.split_layout_inputs()
        self.expected=l.collect_sdk_identity(self.inputs,self.scope,self.objects)
        self.inputs['sdk_identity']=self.expected
        self.adapter.inputs=self.inputs

    def split_loaded(self):
        modules,refs=self.fake_loaded()
        defined=modules['mcp_types._types']
        exec(compile(self.paths['mcp_types._types'].read_bytes(),
                     str(self.paths['mcp_types._types']),'exec'),defined.__dict__)
        for role in l.SDK_TYPES_ROLES:
            name=role.split(':')[1];obj=getattr(defined,name)
            for module in ('mcp_types','mcp.types','gateway.mcp_multi'):
                setattr(modules[module],name,obj)
        impl=modules['httpx2._client']
        exec(compile(self.paths['httpx2._client'].read_bytes(),
                     str(self.paths['httpx2._client']),'exec'),impl.__dict__)
        obj=impl.AsyncClient;obj.__module__='httpx2'
        modules['httpx2'].AsyncClient=obj;refs['httpx2:AsyncClient']=obj
        return modules,refs

    def split_distributions(self,name):
        if name=='mcp':
            return [self.fake_dist()]
        if name=='mcp-types':
            return [types.SimpleNamespace(version='2.3.0',
                metadata=Parser().parsestr('Name: mcp-types\nVersion: 2.3.0\n\n'),
                files=[self.types_meta.relative_to(self.site)]+[
                    self.paths[k].relative_to(self.site) for k in ('mcp_types','mcp_types._types')],
                locate_file=lambda p:self.site/p)]
        raise AssertionError('unexpected selected distribution')

    def test_split_layout_runtime_and_phase_binding(self):
        self.activate_split_layout()
        modules,refs=self.split_loaded()
        with patch.dict(sys.modules,modules),patch('importlib.metadata.distributions',
                                                   side_effect=self.split_distributions):
            sample=l.sdk_runtime_sample(self.adapter,before_use=True,actual_objects=refs)
            self.assertEqual(sample,self.sample(True))
            l.verify_sdk_sample(self.inputs,sample,used=True)
        path,start=self.phase()
        self.assertEqual(len(l.verify_sdk_phase_records(path,start,'SIX')),3)
        self.phase('MIXED',start,path)
        self.assertEqual(len(l.verify_sdk_phase_records(path,start,'MIXED')),2)
        self.assertEqual(c.read(path/'six-sdk-pre-use.json')['raw']['profile'],self.expected['profile'])

    def test_split_layout_wrong_namespace_and_partial_roles(self):
        self.activate_split_layout()
        for role,owner in (('mcp.types:TextContent','mcp.types'),
                           ('mcp.client.session:ClientSession','mcp_types._types'),
                           ('mcp.types:CallToolResult','mcp_types.unrelated'),
                           ('httpx2:AsyncClient','httpx2._client')):
            bad=copy.deepcopy(self.inputs);bad['sdk_identity']['objects'][role]=owner
            with self.assertRaises(ValueError):l.sdk_input_shape(bad)
        bad=copy.deepcopy(self.inputs);bad['sdk_identity']['modules'].pop('httpx2._client')
        with self.assertRaises(ValueError):l.sdk_input_shape(bad)

    def test_split_layout_metadata_drift_duplicate_and_wrong_version(self):
        self.activate_split_layout()
        duplicate=self.site/'mcp_types-2.3.1.dist-info';duplicate.mkdir()
        with self.assertRaises(ValueError):l.verify_sdk_files(self.inputs,self.scope)
        duplicate.rmdir()
        self.types_meta.write_bytes(b'Name: mcp-types\nVersion: 2.3.1\n\n')
        with self.assertRaises(ValueError):l.verify_sdk_files(self.inputs,self.scope)
        inputs=dict(self.inputs);inputs.pop('sdk_identity')
        with self.assertRaises(ValueError):l.collect_sdk_identity(inputs,self.scope,self.objects)

    def test_split_layout_normalized_distribution_discovery(self):
        # Only the selected synthetic site; compare with real stdlib
        # metadata discovery, not a mocked distribution or an SDK import.
        self.activate_split_layout()
        inputs=dict(self.inputs);inputs.pop('sdk_identity')
        def compare():
            importlib.metadata.MetadataPathFinder.invalidate_caches()
            for name,is_types in (('mcp',False),('mcp-types',True)):
                actual={d._path.name for d in importlib.metadata.distributions(
                    name=name,path=[str(self.site)])}
                selected={p.name for p in l.sdk_dist_dirs(self.site,types_dist=is_types)}
                self.assertEqual(selected,actual,name)
        compare()
        self.assertEqual(l.verify_sdk_files(self.inputs,self.scope),self.expected)
        cases=(
            ('mcp.types-2.3.0.dist-info','mcp-types','MCP types'),
            ('mcp__types-2.3.0.dist-info','mcp-types','MCP types'),
            ('MCP_TYPES-2.3.1.dist-info','mcp-types','MCP types'),
            ('mcp...types-2.3.0.egg-info','mcp-types','MCP types'),
            # A noncanonical hyphen in the filename is a version
            # separator to stdlib discovery, not an unrelated package.
            ('mcp-types-2.3.0.dist-info','mcp-types','MCP'),
            ('MCP-2.3.1.egg-info','mcp','MCP'),
        )
        for filename,name,kind in cases:
            with self.subTest(filename=filename):
                folder=self.site/filename;folder.mkdir()
                metadata=folder/('PKG-INFO' if filename.endswith('.egg-info') else 'METADATA')
                metadata.write_text('Metadata-Version: 2.1\nName: '+name+'\nVersion: 2.3.0\n\n')
                try:
                    compare()
                    reason='missing or ambiguous selected '+kind+' distribution'
                    with self.assertRaisesRegex(ValueError,reason):
                        l.verify_sdk_files(self.inputs,self.scope,required=True)
                    with self.assertRaisesRegex(ValueError,reason):
                        l.collect_sdk_identity(inputs,self.scope,self.objects)
                finally:
                    metadata.unlink();folder.rmdir()
        compare()
        # Independent legitimate mcp and mcp-types remain selectable.
        self.assertEqual(l.verify_sdk_files(self.inputs,self.scope),self.expected)

    def test_legacy_site_discovery_and_admission(self):
        # Compare both stdlib discovery branches on the selected directory.
        # No SDK import, global site search, or actual installed package.
        cases=(
            ('site-packages','EGG-INFO',None,False),
            ('mcp-2.3.0.egg','EGG-INFO','mcp',False),
            ('mcp_types-2.3.0.egg','EGG-INFO','mcp-types',False),
            ('MCP_TYPES.EGG','egg-info','mcp-types',True),
            ('MCP-2.3.0.EGG','EgG-InFo','mcp',True),
            ('mcp-types-2.3.0.egg','EGG-INFO','mcp',False),
            ('mcp.types-2.3.0.egg','EGG-INFO',None,False),
            ('mcp__types-2.3.0.egg','EGG-INFO',None,False),
            ('other-2.3.0.egg','EGG-INFO',None,False),
            ('mcp-2.3.0.egg.extra','EGG-INFO',None,False),
        )
        for site_name,child,duplicate,as_file in cases:
            with self.subTest(site=site_name,child=child,as_file=as_file):
                fixture=SDKIdentityTests('test_selected_binding_matches_original_entry')
                try:
                    fixture.setUp(site_name)
                    fixture.activate_split_layout()
                    inputs=dict(fixture.inputs);inputs.pop('sdk_identity')
                    def compare(extra=None):
                        importlib.metadata.MetadataPathFinder.invalidate_caches()
                        for name,is_types in (('mcp',False),('mcp-types',True)):
                            actual={d._path.name for d in importlib.metadata.distributions(
                                name=name,path=[str(fixture.site)])}
                            selected={p.name for p in l.sdk_dist_dirs(fixture.site,types_dist=is_types)}
                            self.assertEqual(len(actual),1+int(extra==name),name)
                            self.assertEqual(selected,actual,name)
                    compare()
                    self.assertEqual(l.verify_sdk_files(fixture.inputs,fixture.scope),fixture.expected)
                    legacy=fixture.site/child
                    if as_file:
                        metadata=legacy
                    else:
                        legacy.mkdir();metadata=legacy/'PKG-INFO'
                    metadata.write_text('Metadata-Version: 2.1\nName: '+(duplicate or 'mcp-types')+
                                        '\nVersion: 2.3.0\n\n')
                    compare(duplicate)
                    if duplicate:
                        kind='MCP types' if duplicate=='mcp-types' else 'MCP'
                        reason='missing or ambiguous selected '+kind+' distribution'
                        with self.assertRaisesRegex(ValueError,reason):
                            l.verify_sdk_files(fixture.inputs,fixture.scope,required=True)
                        with self.assertRaisesRegex(ValueError,reason):
                            l.collect_sdk_identity(inputs,fixture.scope,fixture.objects)
                        # A sole legacy candidate cannot substitute for the
                        # required canonical dist-info metadata either.
                        key='types_metadata' if duplicate=='mcp-types' else 'metadata'
                        canonical=Path(fixture.expected[key]['path'])
                        canonical.unlink();canonical.parent.rmdir()
                        with self.assertRaisesRegex(ValueError,reason):
                            l.verify_sdk_files(fixture.inputs,fixture.scope,required=True)
                        with self.assertRaisesRegex(ValueError,reason):
                            l.collect_sdk_identity(inputs,fixture.scope,fixture.objects)
                    else:
                        self.assertEqual(l.verify_sdk_files(fixture.inputs,fixture.scope),fixture.expected)
                        self.assertEqual(l.collect_sdk_identity(inputs,fixture.scope,fixture.objects),
                                         fixture.expected)
                finally:
                    fixture.doCleanups()

    def test_split_layout_missing_or_shadowed_definition(self):
        self.activate_split_layout()
        shadow=self.site/'mcp_types/_types/__init__.py'
        shadow.parent.mkdir();shadow.write_text('# ambiguous')
        with self.assertRaises(ValueError):l.verify_sdk_files(self.inputs,self.scope)
        shadow.unlink();shadow.parent.rmdir()
        self.paths['httpx2._client'].unlink()
        with self.assertRaises((OSError,ValueError)):l.verify_sdk_files(self.inputs,self.scope)

    def test_split_layout_rejects_legacy_downgrade_before_use(self):
        inputs,objects=self.split_layout_inputs()
        legacy=dict(objects)
        for role in l.SDK_TYPES_ROLES:legacy[role]='mcp.types'
        with self.assertRaisesRegex(ValueError,'layout/profile mismatch'):
            l.collect_sdk_identity(inputs,self.scope,legacy)

    def test_split_layout_mismatched_runtime_distribution(self):
        self.activate_split_layout()
        for fault in ('missing','duplicate','membership','version','origin'):
            def distributions(name):
                values=self.split_distributions(name)
                if name=='mcp-types':
                    if fault=='missing':return []
                    if fault=='duplicate':return values*2
                    if fault=='membership':values[0].files=values[0].files[:-1]
                    if fault=='version':values[0].version='2.3.1'
                    if fault=='origin':values[0].locate_file=lambda p:self.site/'other'/p
                return values
            with self.subTest(fault=fault),patch('importlib.metadata.distributions',side_effect=distributions):
                with self.assertRaises((ValueError,OSError)):l.sdk_runtime_sample(self.adapter)

    def test_split_layout_forged_aliases_and_httpx_code_origin(self):
        self.activate_split_layout()
        for fault in ('type-owner','types-export','httpx-export','httpx-code'):
            modules,refs=self.split_loaded()
            if fault=='type-owner':
                modules['mcp_types._types'].TextContent=type('TextContent',(),{})
            elif fault=='types-export':
                modules['mcp_types'].TextContent=type('TextContent',(),{})
            elif fault=='httpx-export':
                modules['httpx2._client'].AsyncClient=type('AsyncClient',(),{})
            else:
                modules['httpx2'].AsyncClient.__init__=lambda self:None
            with self.subTest(fault=fault),patch.dict(sys.modules,modules),patch(
                    'importlib.metadata.distributions',side_effect=self.split_distributions):
                with self.assertRaises(ValueError):
                    l.sdk_runtime_sample(self.adapter,before_use=True,actual_objects=refs)

    def test_split_layout_bad_static_export_or_overload(self):
        self.activate_split_layout()
        inputs=dict(self.inputs);inputs.pop('sdk_identity')
        for module,body in (
                ('mcp_types','from mcp_types._types import TextContent, ToolAnnotations\n'),
                ('mcp_types._types','class TextContent: pass\nclass ToolAnnotations: pass\n'),
                ('mcp.client.session','class ClientSession:\n    @overload\n    async def call_tool(self): ...\n'),
                ('httpx2._client','class AsyncClient: pass\n')):
            p=self.paths[module];old=p.read_bytes()
            try:
                p.write_text(body)
                with self.subTest(module=module),self.assertRaises(ValueError):
                    l.collect_sdk_identity(inputs,self.scope,self.objects)
            finally:p.write_bytes(old)

    def test_split_layout_sample_and_one_use_not_mixed(self):
        self.activate_split_layout()
        sample=self.sample(True);sample.pop('types_metadata')
        with self.assertRaises(ValueError):l.verify_sdk_sample(self.inputs,sample,used=True)
        grant=self.grant()
        pre={'inputs_sha256':c.digest(self.inputs),'inputs':self.inputs,'sdk_preflight':self.expected,
             'one_use':grant,'host_sha256':'1'*64,'qualification_sha256':'2'*64,
             'owner_decision_sha256':'3'*64,'legacy_effects_sha256':'4'*64,
             'live_checks_sha256':'5'*64,'prior_outputs':{},'reconciled':{}}
        session={k:pre[k] for k in ('inputs_sha256','host_sha256','qualification_sha256',
                                    'owner_decision_sha256','one_use')}
        self.assertEqual(w.bound_preflight(pre,session,{}),c.digest(pre))
        bad=dict(session);bad.pop('one_use')
        with self.assertRaises(ValueError):w.bound_preflight(pre,bad,{})
        bad=copy.deepcopy(pre);bad['sdk_preflight']['profile']=l.SDK_PROFILE
        with self.assertRaises(ValueError):w.bound_preflight(bad,session,{})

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
        grant=self.grant()
        auth={'bounded_acceptance_design':l.SDK_DESIGN,'sdk_identity_sha256':c.digest(self.expected),
              'approved_run_id':grant['run_id']}
        owner=dict(auth,approval_ref=grant['approval_ref']);q=dict(auth)
        session={'one_use':grant,'owner_decision_sha256':c.digest(owner),
                 'qualification_sha256':c.digest(q),'inputs_sha256':c.digest(self.inputs)}
        bundle={'inputs':self.inputs,'owner':owner,'qualification':q,'session':session}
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
        grant=self.grant()
        pre={'inputs_sha256':c.digest(self.inputs),'inputs':self.inputs,'sdk_preflight':self.expected,'one_use':grant,
             'host_sha256':'1'*64,'qualification_sha256':'2'*64,'owner_decision_sha256':'3'*64,
             'legacy_effects_sha256':'4'*64,'live_checks_sha256':'5'*64,'prior_outputs':{},'reconciled':{}}
        session={k:pre[k] for k in ('inputs_sha256','host_sha256','qualification_sha256','owner_decision_sha256','one_use')}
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


    def one_use_fixture(self,run_id='sdk1'):
        from test_repeatable_dev_workflow import WorkflowTests
        b=WorkflowTests('test_repeat_success_with_fresh_layout_and_preserved_output')
        b.setUp();self.addCleanup(b.doCleanups)
        b.inputs.update(self.inputs)
        b.session.update(inputs_sha256=c.digest(b.inputs),one_use=self.grant(run_id))
        pre=dict(b.live,inputs=b.inputs,inputs_sha256=c.digest(b.inputs),
                 sdk_preflight=self.expected,one_use=b.session['one_use'])
        return b,pre

    def allocate(self,b,pre,run_id,verify=None):
        return c.new_run(b.coord,b.session,run_id,pre['reconciled'],c.digest(pre['inputs']),
                         c.digest(pre),preflight_value=pre,
                         verify_current=verify if verify is not None else lambda:c.digest(pre))

    def assert_no_allocation(self,b,pre,run_id,reason):
        ledger=(b.coord/c.JOURNAL).read_bytes()
        dirs={p.name for p in (b.coord/'runs').iterdir()}
        with self.assertRaisesRegex(ValueError,reason):
            with self.allocate(b,pre,run_id):
                self.fail('unexpected START')
        self.assertEqual((b.coord/c.JOURNAL).read_bytes(),ledger)
        self.assertEqual({p.name for p in (b.coord/'runs').iterdir()},dirs)

    def test_wrong_id_and_mixed_schema_refuse_before_start(self):
        b,pre=self.one_use_fixture()
        self.assert_no_allocation(b,pre,'different','wrong approved prospective')
        broken=dict(pre);broken.pop('one_use')
        self.assert_no_allocation(b,broken,'sdk1','preflight/session')
        broken=dict(pre,inputs={})
        self.assert_no_allocation(b,broken,'sdk1','current input/preflight mismatch')
        # Match the input digests to exercise the independent schema gate,
        # rather than stopping at the earlier digest check.
        legacy_inputs=dict(pre['inputs']);legacy_inputs.pop('sdk_identity')
        legacy_digest=c.digest(legacy_inputs)
        b.session['inputs_sha256']=legacy_digest
        broken=dict(pre,inputs=legacy_inputs,inputs_sha256=legacy_digest)
        self.assert_no_allocation(b,broken,'sdk1','exact one-use')

    def test_read_only_preflight_or_decline_does_not_consume(self):
        b,pre=self.one_use_fixture()
        self.assertEqual(w.bound_preflight(pre,b.session,{}),c.digest(pre))
        self.assertEqual(w.bound_preflight(pre,b.session,{}),c.digest(pre))
        with self.assertRaisesRegex(ValueError,'preflight changed'):
            with self.allocate(b,pre,'sdk1',verify=lambda:'0'*64):
                self.fail('declined preflight created START')
        self.assertEqual((b.coord/c.JOURNAL).read_bytes(),b'')
        self.assertEqual(list((b.coord/'runs').iterdir()),[])
        with self.allocate(b,pre,'sdk1') as control:
            self.assertEqual(control.start['one_use'],b.session['one_use'])
            self.assertEqual(c.ledger_inventory(b.coord)['sdk1'].keys(),{'START'})
            self.assertFalse((control.path/'effect-intent.json').exists())
        self.assert_no_allocation(b,pre,'sdk1','already consumed')

    def test_consumed_unresolved_grant_rewrapped_id_refused(self):
        b,pre=self.one_use_fixture()
        with self.allocate(b,pre,'sdk1'):
            pass
        # New wrapper, new run ID and changed session digest, same actual
        # canonical approval locator. Refuse at START regardless of outcome.
        b.session['one_use']=self.grant('sdk2')
        pre=dict(pre,one_use=b.session['one_use'])
        self.assert_no_allocation(b,pre,'sdk2','already consumed')

    def test_expired_prospective_grant_no_start(self):
        b,pre=self.one_use_fixture()
        b.session['expires_epoch']=0
        self.assert_no_allocation(b,pre,'sdk1','risk/expiry')

    def test_noncanonical_owner_ref_rejected(self):
        b,pre=self.one_use_fixture()
        b.session['one_use']=dict(b.session['one_use'],approval_ref=l.H1_PR_URL+'#issuecomment-0501')
        pre=dict(pre,one_use=b.session['one_use'])
        self.assert_no_allocation(b,pre,'sdk1','invalid prospective one-use grant')


class SDKLifecycleTests(unittest.TestCase):
    """Real existing parent/worker/client/receipt/seal path, inert foreign seams.

    Compose existing STOP/O1 fixtures, not a new launcher. The installed SDK
    verifier is exercised against synthetic files by SDKIdentityTests; here
    the synthetic sampler represents those selected identities while actual
    worker callbacks, full original result oracles and the ledger stay real.
    """
    def setUp(self, site_name='site-packages'):
        from test_stop_recovery_v11 import StopRecoveryLive
        self.live=StopRecoveryLive('test_live_zero_stop_and_empty_sample')
        self.live.setUp();self.addCleanup(self.live.doCleanups)
        self.sdk=SDKIdentityTests('test_selected_binding_matches_original_entry')
        self.sdk.setUp(site_name);self.addCleanup(self.sdk.doCleanups)
        if getattr(self,'SPLIT_LAYOUT',False):self.sdk.activate_split_layout()
        self.b=self.live.b;self.a=self.live.a;self.h=self.live.h
        self.path=self.live.path
        self.before_calls=list(self.live.client.calls)
        self.samples=[];self.static_checks=0;self.fault=None
        self.worker_phases=[]
        self.bind_prospective()

    def bind_prospective(self):
        import repeatable_dev_entry as e
        from clients import observe_dev003_six_rev15 as six
        from clients import observe_dev003_mixed_rev15 as mixed
        inputs=self.b.inputs
        inputs['sdk_identity']=copy.deepcopy(self.sdk.expected)
        for role,pin in self.sdk.inputs['pins'].items():
            pin=copy.deepcopy(pin)
            if role=='service_python':
                pin.update(resolved=pin['path'],sha256='a'*64)
            inputs['pins'][role]=pin
        grant=self.sdk.grant('r2',501)
        old=self.a.bundle;note=self.a.note
        q=dict(old['qualification'],inputs_sha256=c.digest(inputs),
               bounded_acceptance_design=l.SDK_DESIGN,sdk_identity_sha256=c.digest(self.sdk.expected),
               approved_run_id='r2')
        session=self.b.session
        session.update(inputs_sha256=c.digest(inputs),qualification_sha256=c.digest(q),one_use=grant)
        owner=dict(old['owner'],inputs_sha256=c.digest(inputs),qualification_sha256=c.digest(q),
                   bounded_acceptance_design=l.SDK_DESIGN,sdk_identity_sha256=c.digest(self.sdk.expected),
                   approved_run_id='r2',approval_ref=grant['approval_ref'])
        session['owner_decision_sha256']=c.digest(owner)
        bundle={'session':session,'inputs':inputs,'owner':owner,'qualification':q,'legacy':old['legacy']}
        self.bundle_path=self.h.root/'sdk-normal-bundle.json';c.save(self.bundle_path,bundle)
        def verify_selected(inputs,prepared,package_root=None,bundle_path=None):
            if 'sdk_identity' in inputs:
                self.assertEqual(l.verify_sdk_files(inputs,l.InstalledInputScope(
                    prepared,package_root,bundle_path),required=True),self.sdk.expected)
                self.static_checks+=1
            # The other installed tool roles are the inherited inert H1 seam.
            return {k:Path(pin['path']) for k,pin in inputs['pins'].items()}
        self.h.patch(l,'verify_pins',verify_selected)
        l.LocalAdapter.__init__(self.a,self.h.root,self.h.coord,bundle,c.digest(bundle),
                                self.h.newpkg,self.h.new_sha,self.bundle_path)
        self.a.note=note;self.a.enable_stop_recovery()
        self.h.patch(e,'observe_service_runtime',
                     lambda adapter:dict(e.expected_service_runtime(adapter),loaded=[]))
        def sampler(adapter,*,before_use=False,actual_objects=None):
            # Verify actual selected synthetic file bytes at every witness;
            # modules themselves are the existing inert transport test doubles.
            self.assertEqual(l.verify_sdk_files(adapter.inputs,l.InstalledInputScope(
                adapter.prepared,adapter.package_root,adapter.bundle_path),required=True),self.sdk.expected)
            if before_use:
                self.assertEqual(actual_objects,{
                    'mcp.client.session:ClientSession':sys.modules['mcp.client.session'].ClientSession,
                    'mcp.client.streamable_http:streamable_http_client':sys.modules['mcp.client.streamable_http'].streamable_http_client,
                    'httpx2:AsyncClient':sys.modules['httpx2'].AsyncClient})
                if not any(x for x in self.samples if x[1]):
                    self.assertFalse(list(self.path.glob('six-intent-*.json')))
                    self.assertEqual(self.live.client.calls,self.before_calls)
                    if self.fault=='pre-use':
                        raise ValueError('inert SDK identity mismatch before use')
            self.samples.append((self.a.control.phase,before_use))
            return self.sdk.sample(before_use)
        self.h.patch(l,'sdk_runtime_sample',sampler)
        def dispatch(parent,prepared,phase):
            self.assertGreater(self.static_checks,0,'pre-first-foreign static SDK check missing')
            real_parent=os.getpid()
            service=self.a.paths['service_python']
            def fake_process(argv,**kw):
                self.assertEqual(kw['pass_fds'],(parent.lock_fd,))
                self.assertEqual(argv[0],str(service))
                self.assertEqual(argv[argv.index('--run-id')+1],parent.start['run_id'])
                self.assertEqual(argv[argv.index('--phase')+1],phase)
                args=types.SimpleNamespace(lock_fd=parent.lock_fd,run_id=parent.start['run_id'],
                                           phase=phase,package_sha256=self.h.new_sha)
                def six_body(child,prepared):
                    self.a.control=child
                    return six.run(child,prepared)
                def mixed_body(child,prepared,**kwargs):
                    self.a.control=child
                    return mixed.run(child,prepared,**kwargs)
                six_ns=types.SimpleNamespace(**dict(vars(six),run=six_body))
                mixed_ns=types.SimpleNamespace(**dict(vars(mixed),run=mixed_body))
                self.worker_phases.append(phase)
                # Same actual inherited physical FD; only process IDs and
                # selected interpreter identity are synthetic, never a spawn.
                with patch('os.getpid',return_value=real_parent+1),patch('os.getppid',return_value=real_parent), \
                     patch.object(sys,'executable',str(service)),patch.object(sys,'prefix',str(service.parent.parent)), \
                     patch.object(sys,'base_prefix','/inert/base'):
                    try:
                        e.worker(c,self.a,self.h.newpkg,args,six_ns,mixed_ns)
                    finally:
                        self.a.control=parent
                if phase=='SIX' and self.fault=='lost-end':
                    (parent.path/'six-sdk-end.json').unlink()
                return types.SimpleNamespace(returncode=1 if phase=='SIX' and self.fault=='worker-failed' else 0)
            with patch('subprocess.run',side_effect=fake_process):
                e.dispatch(parent,self.a,self.h.newpkg,self.h.new_sha,
                           self.bundle_path,c.digest(bundle),phase)
        self.b.six['run']=lambda control,prepared:dispatch(control,prepared,'SIX')
        self.b.mixed['run']=lambda control,prepared,**kwargs:dispatch(control,prepared,'MIXED')

    def assert_consumed_after_terminal(self):
        before=(self.h.coord/c.JOURNAL).read_bytes()
        calls=list(self.live.client.calls)
        with self.assertRaisesRegex(ValueError,'wrong approved prospective'):
            self.b.execute('r3')
        with self.assertRaisesRegex(ValueError,'already consumed'):
            self.b.execute('r2')
        # Rewrap the same actual approval reference in a distinct otherwise
        # coherent prospective envelope. The locked old START must refuse it.
        pre=self.a.preflight()
        new=dict(self.a.session,one_use=self.sdk.grant('r3',501),
                 owner_decision_sha256='a'*64)
        pre=dict(pre,one_use=new['one_use'],owner_decision_sha256=new['owner_decision_sha256'])
        with self.assertRaisesRegex(ValueError,'already consumed'):
            with c.new_run(self.h.coord,new,'r3',pre['reconciled'],pre['inputs_sha256'],
                           c.digest(pre),preflight_value=pre,verify_current=lambda:c.digest(pre)):
                self.fail('consumed approval reallocated START')
        self.assertFalse((self.h.coord/'runs/r3').exists())
        self.assertEqual((self.h.coord/c.JOURNAL).read_bytes(),before)
        self.assertEqual(self.live.client.calls,calls)

    def test_complete_worker_dispatch_advance_and_seal(self):
        self.live.decline_at=None
        self.assertEqual(self.live.execute(),'COMPLETED')
        self.assertEqual(self.worker_phases,['SIX','MIXED'])
        start=c.read_start(self.path)
        six=l.verify_sdk_phase_records(self.path,start,'SIX')
        mixed=l.verify_sdk_phase_records(self.path,start,'MIXED')
        self.assertEqual(len(six),3);self.assertEqual(len(mixed),2)
        proof=c.read(self.path/'run-proof.json')['raw']
        for name,digest in dict(six,**mixed).items():
            self.assertEqual(proof['files'][name],digest)
        self.assertEqual(c.read(self.path/'client-terminal.json')['raw']['observed_success_count'],18)
        self.assertEqual(set(l.history(self.h.coord,{})[0]),{'r1','r2'})
        self.assert_consumed_after_terminal()

    def test_known_stop_preserves_original_prefix_seal_and_consumption(self):
        self.live.assert_known(0)
        self.assertEqual(self.worker_phases,['SIX'])
        start=c.read_start(self.path)
        sdk=l.verify_sdk_phase_records(self.path,start,'SIX')
        proof=c.read(self.path/'run-proof.json')['raw']
        self.assertEqual(proof['terminal'],l.STOP_KIND)
        for name,digest in sdk.items():
            self.assertEqual(proof['original']['records'][name]['bytes']['sha256'],digest)
        self.assert_consumed_after_terminal()

    def test_known_nonzero_keeps_original_failure_and_consumption(self):
        self.live.decline_at=None
        self.live.client.failure=('MCP','S1',{'exit_code':1,'stdout':'1 failed in 0.1s'})
        self.assertEqual(self.live.execute(),'FAILED')
        start=c.read_start(self.path)
        proof=c.read(self.path/'run-proof.json')['raw']
        self.assertEqual(proof['terminal'],'FAILED')
        for name,digest in l.verify_sdk_phase_records(self.path,start,'SIX').items():
            self.assertEqual(proof['files'][name],digest)
        self.assertFalse((self.path/'mixed-entry.json').exists())
        l.history(self.h.coord,{})
        self.assert_consumed_after_terminal()

    def assert_unsealed(self):
        self.assertEqual(self.worker_phases,['SIX'])
        for name in ('mixed-entry.json','run-proof.json','terminal.json'):
            self.assertFalse((self.path/name).exists(),name)

    def test_missing_end_after_real_worker_refuses_successor_and_seal(self):
        self.live.decline_at=None;self.fault='lost-end'
        with self.assertRaises((ValueError,OSError)):
            self.live.execute()
        self.assert_unsealed()
        self.assertEqual(c.read(self.path/'client-terminal.json')['raw']['observed_success_count'],18)

    def test_failed_phase_process_keeps_original_receipts_unsealed(self):
        self.live.decline_at=None;self.fault='worker-failed'
        with self.assertRaisesRegex(ValueError,'phase process failed'):
            self.live.execute()
        self.assert_unsealed()
        self.assertEqual(c.read(self.path/'six-process.json')['raw']['returncode'],1)

    def test_pre_use_mismatch_stops_before_requests(self):
        self.live.decline_at=None;self.fault='pre-use'
        with self.assertRaises((ValueError,OSError,RuntimeError)):
            self.live.execute()
        self.assert_unsealed()
        self.assertFalse(list(self.path.glob('six-intent-*.json')))
        self.assertEqual(self.live.client.calls,self.before_calls)


class SDKSplitLifecycleTests(SDKLifecycleTests):
    """Same worker/ledger lifecycle with the split identity schema."""
    SPLIT_LAYOUT=True

    def put_normalized_duplicate(self,name):
        folder=self.sdk.site/name;folder.mkdir()
        metadata=folder/'METADATA'
        metadata.write_bytes(b'Metadata-Version: 2.1\nName: mcp-types\nVersion: 2.3.0\n\n')
        return metadata

    def assert_pre_start_unchanged(self,ledger,paths):
        self.assertEqual((self.h.coord/c.JOURNAL).read_bytes(),ledger)
        self.assertEqual({p.name for p in (self.h.coord/'runs').iterdir()},paths)
        self.assertFalse(self.path.exists())
        self.assertEqual(self.worker_phases,[])
        self.assertEqual(self.live.client.calls,self.before_calls)

    def test_normalized_duplicates_refused_before_workflow_start(self):
        ledger=(self.h.coord/c.JOURNAL).read_bytes()
        paths={p.name for p in (self.h.coord/'runs').iterdir()}
        for name in ('mcp.types-2.3.0.dist-info','mcp__types-2.3.0.dist-info'):
            with self.subTest(name=name):
                metadata=self.put_normalized_duplicate(name)
                try:
                    # If the static guard is bypassed, trap the workflow
                    # at allocation entry before even a synthetic START.
                    with patch.object(w,'new_run',side_effect=AssertionError(
                            'ambiguous distribution reached START entry')) as allocate:
                        with self.assertRaisesRegex(ValueError,'missing or ambiguous selected MCP types distribution'):
                            self.live.execute()
                        allocate.assert_not_called()
                    self.assert_pre_start_unchanged(ledger,paths)
                finally:
                    metadata.unlink();metadata.parent.rmdir()

    def test_normalized_duplicate_drift_refused_under_lock_before_start(self):
        ledger=(self.h.coord/c.JOURNAL).read_bytes()
        paths={p.name for p in (self.h.coord/'runs').iterdir()}
        allocate=w.new_run
        def inject_then_allocate(*args,**kwargs):
            self.assertGreater(self.static_checks,0)
            self.put_normalized_duplicate('mcp__types-2.3.0.dist-info')
            return allocate(*args,**kwargs)
        # Initial preflight was valid. The actual new_run lock and second
        # preflight must refuse a newly appeared same-site distribution.
        with patch.object(w,'new_run',side_effect=inject_then_allocate), \
                patch.object(self.b,'g05',side_effect=AssertionError('unexpected setup after ambiguous distribution')) as setup:
            with self.assertRaisesRegex(ValueError,'missing or ambiguous selected MCP types distribution'):
                self.live.execute()
            setup.assert_not_called()
        self.assert_pre_start_unchanged(ledger,paths)


class SDKLegacySiteLifecycleTests(unittest.TestCase):
    """Actual synthetic controller preflight/lock, with legacy site aliases."""
    def check_refusal(self,locked):
        for site,name,kind in (('mcp-2.3.0.egg','mcp','MCP'),
                               ('mcp_types-2.3.0.egg','mcp-types','MCP types')):
            with self.subTest(site=site,locked=locked):
                fixture=SDKSplitLifecycleTests('test_normalized_duplicates_refused_before_workflow_start')
                try:
                    fixture.setUp(site)
                    ledger=(fixture.h.coord/c.JOURNAL).read_bytes()
                    paths={p.name for p in (fixture.h.coord/'runs').iterdir()}
                    def inject():
                        folder=fixture.sdk.site/'EGG-INFO'
                        folder.mkdir()
                        (folder/'PKG-INFO').write_text('Metadata-Version: 2.1\nName: '+name+
                                                      '\nVersion: 2.3.0\n\n')
                        importlib.metadata.MetadataPathFinder.invalidate_caches()
                        self.assertEqual(len(list(importlib.metadata.distributions(
                            name=name,path=[str(fixture.sdk.site)]))),2)
                    reason='missing or ambiguous selected '+kind+' distribution'
                    if locked:
                        allocate=w.new_run
                        def inject_then_allocate(*args,**kwargs):
                            self.assertGreater(fixture.static_checks,0)
                            inject()
                            return allocate(*args,**kwargs)
                        with patch.object(w,'new_run',side_effect=inject_then_allocate), \
                                patch.object(fixture.b,'g05',side_effect=AssertionError(
                                    'unexpected setup after legacy distribution ambiguity')) as setup:
                            with self.assertRaisesRegex(ValueError,reason):
                                fixture.live.execute()
                            setup.assert_not_called()
                    else:
                        inject()
                        with patch.object(w,'new_run',side_effect=AssertionError(
                                'legacy distribution ambiguity reached START entry')) as allocate:
                            with self.assertRaisesRegex(ValueError,reason):
                                fixture.live.execute()
                            allocate.assert_not_called()
                    fixture.assert_pre_start_unchanged(ledger,paths)
                finally:
                    fixture.doCleanups()

    def test_legacy_duplicates_refused_before_workflow_start(self):
        self.check_refusal(False)

    def test_legacy_duplicate_drift_refused_under_lock_before_start(self):
        self.check_refusal(True)


class ExactFix003OracleTests(unittest.TestCase):
    """Exact old immutable client bytes, synthetic old-grade original run only."""
    def setUp(self):
        from test_stop_recovery_v11 import StopRecoveryLive
        self.live=StopRecoveryLive('test_live_zero_stop_and_empty_sample')
        self.live.setUp();self.addCleanup(self.live.doCleanups)
        self.live.decline_at=None
        self.assertEqual(self.live.execute(),'COMPLETED')
        self.path=self.live.path;self.start=c.read_start(self.path)
        self.root=self.live.h.root/'fix003-test-oracle';self.root.mkdir(mode=0o700)
        (self.root/'clients').mkdir(mode=0o700)
        import repeatable_dev_fixtures as f
        hashes={'clients/observe_dev003_six_rev15.py':'36a0cf58f7eb92c3e1a4276c23415896acf31df96fcab130d84da44c3173a8a2',
                'clients/observe_dev003_mixed_rev15.py':'314191617e0867912f6b2b77f6f9cfb3ca21cd9d6f16300236d494cb0f3aaa8b'}
        for rel,expected in hashes.items():
            raw=(Path(__file__).resolve().parent/'historical_oracle_fix003'/Path(rel).name).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(),expected)
            f.write_new(self.root/rel,raw)
        self.bundle={'inputs':dict(l.original_preflight(self.path,self.start)['inputs'],
              package_sha256='ab40d3b4747ecd0468eae147b583e122c06fead3d93c3dbb26e7b91d31d63cc6',
              six_path=str(self.root/'clients/observe_dev003_six_rev15.py'))}
        self.record={'package_sample':{'files':{rel:{'bytes':{'sha256':digest}}
                                             for rel,digest in hashes.items()}}}

    def test_exact_old_oracle_and_drift_denial_without_promotion(self):
        before={p.name:p.read_bytes() for p in self.path.iterdir() if p.is_file()}
        calls=list(self.live.client.calls)
        modules=tuple(sys.modules[n] for n in ('_rev15_six','_rev15_mixed'))
        six,mixed=l.stop_client_oracles(self.bundle,self.record)
        self.assertIsNot(six,vars(modules[0]));self.assertIsNot(mixed,vars(modules[1]))
        view=l.H1ReadOnlyView(self.path,self.start)
        self.assertEqual(mixed['six_receipts'](view,six,Path(self.bundle['inputs']['six_path'])),view.six_hashes())
        self.assertEqual(l.verify_sdk_phase_records(self.path,self.start,'SIX'),{})
        self.assertEqual(l.verify_sdk_phase_records(self.path,self.start,'MIXED'),{})
        self.assertEqual(tuple(sys.modules[n] for n in ('_rev15_six','_rev15_mixed')),modules)
        self.assertEqual(self.live.client.calls,calls)
        self.assertEqual({p.name:p.read_bytes() for p in self.path.iterdir() if p.is_file()},before)
        old=Path(self.bundle['inputs']['six_path']);old.write_bytes(old.read_bytes()+b'\n# inert drift\n')
        with self.assertRaisesRegex(ValueError,'retained FIX-003 oracle drift'):
            l.stop_client_oracles(self.bundle,self.record)

    def test_old_schema_extra_sdk_witness_refused(self):
        c.save(self.path/'six-sdk-start.json',{'binding':c.run_binding(self.start),'raw':{}})
        with self.assertRaisesRegex(ValueError,'unexpected prospective SDK proof'):
            l.history(self.live.h.coord,{})


if __name__=='__main__':
    unittest.main()
