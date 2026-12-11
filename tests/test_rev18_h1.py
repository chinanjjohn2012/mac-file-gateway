"""H1 full synthetic stopped-prefix and history transition, no foreign calls.

Use the original SIX/MIXED client bodies and actual controller/receipt/backup
logic with explicitly inert product/setup/transport and installed host seams.
All mutated history/locks/files below are disposable Linux fixtures, NEVER
the owner's historical run or actual authorization.
"""
import copy
import fcntl
import hashlib
import os
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import patch

import repeatable_dev_control as c
import repeatable_dev_entry as e
import repeatable_dev_fixtures as f
import repeatable_dev_local as l
import repeatable_dev_workflow as w
from clients import observe_dev003_six_rev15 as six
from clients import observe_dev003_mixed_rev15 as mixed
from test_rev18_o1 import O1Tests


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class H1Tests(unittest.TestCase):
    def setUp(self):
        o=O1Tests('test_complete_and_sealed_history')
        o.setUp();self.addCleanup(o.doCleanups)
        self.o=o;self.b=o.b;self.a=o.h.a;self.client=o.client
        self.b.check_immutable=self.a.check_immutable  # same inert installed-input seam
        self.root=self.b.prepared
        self.coord=self.root/'rev15-control'
        self.b.coord.rename(self.coord);self.b.coord=self.coord;self.a.coordinator=self.coord
        self.oldpkg=self.root/'old-control';self.newpkg=self.root/'h1-control'
        source=Path(__file__).resolve().parent.parent/'package'
        self.old_sha=self.copy_package(source,self.oldpkg,old=True)
        self.new_sha=self.copy_package(source,self.newpkg,old=False)
        self.b.six_path=self.oldpkg/'clients/observe_dev003_six_rev15.py'
        self.patch(six,'__file__',str(self.newpkg/'clients/observe_dev003_six_rev15.py'))
        self.patch(mixed,'__file__',str(self.newpkg/'clients/observe_dev003_mixed_rev15.py'))
        p=patch.dict(sys.modules,{'_rev15_six':six,'_rev15_mixed':mixed});p.start();self.addCleanup(p.stop)
        inputs=self.b.inputs
        for role in l.REQUIRED_ROLES:
            inputs['pins'].setdefault(role,{'path':'/inert/'+role,'resolved':'/inert/'+role,'sha256':'a'*64})
        inputs['pins']['base_python']={'path':sys.executable,'resolved':sys.executable,'sha256':'a'*64}
        inputs['trusted_toolchain']={'design':c.DESIGN,'kind':l.TRUSTED_TOOLCHAIN_KIND,
            'scope':l.TRUSTED_TOOLCHAIN_SCOPE,'note':'Synthetic trusted toolchain test declaration.',
            'installations':{role:{'version':sys.version.split()[0] if role=='base_python' else '3.14.7',
                                  'provenance':'inert synthetic installation'} for role in l.TOOL_ROLES}}
        self.a.paths={role:Path(value['path']) for role,value in inputs['pins'].items()}
        legacy={'disposition':'VERIFIED_PRE_NATIVE_NO_INIT','evidence_refs':['synthetic only'],
                'initial_outputs':{},'inventory':l.legacy_inventory(self.root)}
        self.host={'synthetic_host':'T0 only'}
        inputs.update(package_sha256=self.old_sha,six_path=str(self.b.six_path),
                      legacy_sha256=c.digest(legacy),source_manifest_sha256='a'*64,
                      minimum_free_bytes=1024**3,path_env=os.environ['PATH'])
        self.b.session.update(coordinator=str(self.coord),coordinator_identity=c.domain_identity(self.coord),
                              host_sha256=c.digest(self.host),inputs_sha256=c.digest(inputs))
        qualification={'design':c.DESIGN,'head':c.HEAD,'tree':c.TREE,'external_head':l.H1_OLD_HEAD,
                       'external_tree':l.H1_OLD_TREE,'package_sha256':self.old_sha,
                       'inputs_sha256':c.digest(inputs),'standards':l.H1_PR_URL+'#pullrequestreview-1',
                       'spec':l.H1_PR_URL+'#pullrequestreview-2'}
        self.b.session['qualification_sha256']=c.digest(qualification)
        owner={'decision':'APPROVED_LOCAL_DEV_REPEATABLE_SESSION','risk_accepted':True,
               'inputs_sha256':c.digest(inputs),'host_sha256':c.digest(self.host),
               'expires_epoch':self.b.session['expires_epoch'],'qualification_sha256':c.digest(qualification),
               'approval_ref':l.H1_PR_URL+'#issuecomment-1','trusted_toolchain_sha256':c.digest(inputs['trusted_toolchain'])}
        self.b.session['owner_decision_sha256']=c.digest(owner)
        self.b.live.update({k:self.b.session[k] for k in ('inputs_sha256','host_sha256','qualification_sha256','owner_decision_sha256')})
        self.b.live.update(inputs=inputs,legacy_effects_sha256=inputs['legacy_sha256'],
                           live_checks_sha256=c.digest({'note':self.a.note,'reconciled':{}}))
        self.old=copy.deepcopy(dict(session=self.b.session,inputs=inputs,owner=owner,qualification=qualification,legacy=legacy))
        self.old_path=self.root/'original-bundle.json';c.save(self.old_path,self.old)
        # Model the original fixed init and dispatch receipt shapes. No real Git,
        # product constructor, SDK socket, subprocess or installed dependency.
        command=self.a.command
        def setup(control,label,argv,cwd,env=None):
            result=command(control,label,argv,cwd,env)
            if label=='git-init':
                git=Path(cwd)/'.git'
                f.write_new(git/'HEAD',b'ref: refs/heads/main\n')
                for rel in ('objects','objects/info','objects/pack','refs','refs/heads','refs/tags'):
                    (git/rel).mkdir(mode=0o700)
            return result
        self.a.command=setup
        def wrap(original,phase):
            def run(control,prepared,**kwargs):
                tag=phase.lower()
                c.save(control.path/(tag+'-dispatch.json'),{'binding':control.binding(),'phase':phase,
                    'parent_pid':os.getpid(),'lock_fd':control.lock_fd,'domain':control.domain,
                    'begin':control.begin,'until':control.until,'phase_begin':control.phase_begin,
                    'entry_sha256':c.digest(c.read(control.path/(tag+'-entry.json')))})
                observed=e.expected_service_runtime(self.a)
                c.save(control.path/(tag+'-worker-start.json'),{'binding':control.binding(),'raw':{
                    'phase':phase,'pid':os.getpid()+1,'runtime_observation':dict(observed,loaded=[])}})
                control.admission_check=lambda fresh=False,mixed_stage=None:self.a.verify_active_inputs(control,phase,fresh=fresh,mixed_stage=mixed_stage)
                original(control,prepared,**kwargs)
                c.save(control.path/(tag+'-process.json'),{'binding':control.binding(),'raw':{'returncode':0}})
            return run
        self.b.six['run']=wrap(six.run,'SIX');self.b.mixed['run']=wrap(mixed.run,'MIXED')
        original=l.LocalAdapter.verify_mixed_inputs
        def historical_stop(adapter,control,stage):
            if stage=='BEFORE':
                (control.path/'mixed/private/git-state').mkdir(mode=0o700)
                raise ValueError('inert historical post-write admission refusal')
            return original(adapter,control,stage)
        with patch.object(l.LocalAdapter,'verify_mixed_inputs',historical_stop):
            self.assertEqual(self.b.execute(),'UNKNOWN')
        self.path=self.coord/'runs/r1';self.start=c.read_start(self.path)
        self.end=c.read(self.path/'terminal.json')
        self.assertEqual(c.read(self.path/'client-terminal.json')['raw']['observed_success_count'],18)
        self.assertEqual(c.read(self.path/'mixed-terminal.json')['raw']['phases'],[])
        self.assertNotIn(('exec','MIXED','S1'),self.client.calls)
        self.assertEqual((self.path/'mixed/workspace/py-direct/safe.txt').read_bytes(),b'BEFORE\n')
        self.original_ledger=(self.coord/c.JOURNAL).read_bytes()
        original_hashes={name:sha((self.path/name).read_bytes()) for name in l.H1_ORIGINAL}
        for name,value in {'H1_RUN':'r1','H1_ORIGINAL':original_hashes,'H1_OLD_LEDGER':sha(self.original_ledger),
                           'H1_OLD_BUNDLE':c.digest(self.old),'H1_OLD_PACKAGE':self.old_sha}.items():
            self.patch(l,name,value)
        # Only installed/host/source seams are inert. Actual private proof,
        # package/authority canonical bytes, fixed fixtures, and output
        # identity checks remain the real implementation.
        self.patch(l,'host_identity',lambda:self.host)
        self.patch(l,'verify_source',lambda path:'a'*64)
        self.patch(l,'verify_pins',lambda *a,**k:self.a.paths)
        self.patch(sys.stdin,'isatty',lambda:True)
        self.facts=l.H1_NOTE_PREFIX+'Inert T0 positive current facts, no real execution.'
        self.patch(l,'note',lambda prompt:self.facts)
        self.grant_path=self.root/'h1-grant.json'
        self.grant=self.make_grant()
        self.grant_sha=self.put_grant(self.grant)
        self.calls=list(self.client.calls)
        self.output=self.root/'workspace/go-project/bin/app'

    def patch(self,obj,name,value):
        p=patch.object(obj,name,value);p.start();self.addCleanup(p.stop)

    def copy_package(self,source,target,*,old):
        target.mkdir(mode=0o700);(target/'clients').mkdir(mode=0o700)
        rows=[]
        for name in sorted(l.H1_PACKAGE_FILES):
            raw=(source/name).read_bytes()
            if old and name=='repeatable_dev_local.py':
                raw+=b'\n# inert distinct old package identity; never loaded\n'
            f.write_new(target/name,raw)
            rows.append(sha(raw)+'  '+name)
        manifest=('\n'.join(rows)+'\n').encode();f.write_new(target/'PACKAGE.sha256',manifest)
        return sha(manifest)

    def make_grant(self,when=None):
        when=int(time.time()) if when is None else when
        inputs=dict(copy.deepcopy(self.old['inputs']),package_sha256=self.new_sha,
                    six_path=str(self.newpkg/'clients/observe_dev003_six_rev15.py'))
        scope={'design_blob':l.H1_DESIGN,'design_sha256':l.H1_DESIGN_SHA,'run_id':l.H1_RUN,
            'product_head':c.HEAD,'product_tree':c.TREE,'original_start_sha256':l.H1_ORIGINAL['start.json'],
            'original_terminal_sha256':l.H1_ORIGINAL['terminal.json'],'old_ledger_sha256':l.H1_OLD_LEDGER,
            'old_bundle_sha256':l.H1_OLD_BUNDLE,'old_bundle_path':str(self.old_path),
            'old_package_sha256':self.old_sha,'new_package_root':str(self.newpkg),'new_package_sha256':self.new_sha,
            'inputs_sha256':c.digest(inputs),'uid':os.geteuid(),'host_sha256':c.digest(self.host),
            'coordinator':str(self.coord),'domain':c.domain_identity(self.coord),'issued_epoch':when,'expires_epoch':when+3600}
        qualification={'kind':'H1_EXACT_CODE_AND_INPUT_QUALIFICATION','scope_sha256':c.digest(scope),
            'design_blob':l.H1_DESIGN,'inputs_sha256':c.digest(inputs),'external_head':'b'*40,
            'external_tree':'c'*40,'external_index_sha256':'d'*64,'package_sha256':self.new_sha,
            'standards':l.H1_PR_URL+'#pullrequestreview-3','spec':l.H1_PR_URL+'#pullrequestreview-4'}
        owner={'decision':l.H1_DECISION,'scope_sha256':c.digest(scope),'qualification_sha256':c.digest(qualification),
            'trusted_toolchain_sha256':c.digest(inputs['trusted_toolchain']),'risk_accepted':True,
            'approval_ref':l.H1_PR_URL+'#issuecomment-2'}
        return dict(kind=l.H1_GRANT,scope=scope,inputs=inputs,qualification=qualification,owner=owner)

    def put_grant(self,value):
        # Test-only fixture replacement, never performed by implementation.
        self.grant_path.write_bytes(c.canonical_bytes(value)) if self.grant_path.exists() else c.save(self.grant_path,value)
        return c.digest(value)

    def resign(self,value):
        scope=value['scope'];qualification=value['qualification'];owner=value['owner']
        scope['inputs_sha256']=c.digest(value['inputs'])
        qualification.update(scope_sha256=c.digest(scope),inputs_sha256=scope['inputs_sha256'])
        owner.update(scope_sha256=c.digest(scope),qualification_sha256=c.digest(qualification))
        self.grant_sha=self.put_grant(value)

    def apply(self):
        return l.reconcile_h1(self.root,self.coord,'r1',self.grant_path,self.grant_sha,self.newpkg,self.new_sha)

    def refuse(self):
        with self.assertRaises((ValueError,OSError,KeyError,TypeError,RuntimeError)):
            self.apply()
        self.assertFalse((self.path/'reconciliation.json').exists())
        self.assertEqual((self.coord/c.JOURNAL).read_bytes(),self.original_ledger)
        self.assertEqual(c.read(self.path/'terminal.json'),self.end)
        self.assertEqual(self.client.calls,self.calls)

    def legal(self):
        self.assertEqual(self.apply(),l.H1_KIND)
        self.assertEqual(c.read(self.path/'terminal.json'),self.end)
        rows=c.journal_rows(self.coord,c.domain_identity(self.coord))
        self.assertEqual([r['kind'] for r in rows],['START','EFFECTS','TERMINAL','RECONCILED'])
        self.assertTrue((self.coord/c.JOURNAL).read_bytes().startswith(self.original_ledger))
        self.assertEqual(self.client.calls,self.calls)
        return l.history(self.coord,{})

    def successor(self):
        rec,outputs=l.history(self.coord,{})
        self.b.inputs.clear();self.b.inputs.update(copy.deepcopy(self.grant['inputs']))
        self.b.six_path=self.newpkg/'clients/observe_dev003_six_rev15.py'
        self.b.session.update(inputs_sha256=c.digest(self.b.inputs),qualification_sha256='8'*64,
                              owner_decision_sha256='9'*64,expires_epoch=int(time.time())+3600)
        self.b.live.update(inputs=self.b.inputs,inputs_sha256=self.b.session['inputs_sha256'],
                           qualification_sha256=self.b.session['qualification_sha256'],
                           owner_decision_sha256=self.b.session['owner_decision_sha256'],
                           reconciled=rec,prior_outputs=outputs)
        return rec,outputs

    def test_exact_positive_disposition_only_two_writes(self):
        names={str(p.relative_to(self.root)) for p in self.root.rglob('*')}
        rec,outputs=self.legal()
        self.assertEqual(set(rec),{'r1'});self.assertEqual(set(outputs),{'go-project/bin/app'})
        self.assertEqual({str(p.relative_to(self.root)) for p in self.root.rglob('*')}-names,
                         {'rev15-control/runs/r1/reconciliation.json'})
        self.assertFalse((self.path/'run-proof.json').exists())
        self.assertFalse((self.path/'post-effects.json').exists())

    def test_missing_original_setup_log(self):
        (self.path/'g05.stdout').unlink();self.refuse()

    def test_tampered_original_six(self):
        row=c.read(self.path/'REST-S2.json');row['raw']['result']['exit_code']=1
        (self.path/'REST-S2.json').write_bytes(c.canonical_bytes(row));self.refuse()

    def test_missing_original_o1(self):
        (self.path/'child-role-MCP-S3.json').unlink();self.refuse()

    def test_unexpected_later_receipt(self):
        f.write_new(self.path/'mixed-before-read-after.json',b'{}');self.refuse()

    def test_wrong_backup_metadata(self):
        meta=next((self.path/'mixed/workspace/.gateway-backups').glob('*.json'))
        meta.write_bytes(b'{}');self.refuse()

    def test_original_state_quarantine(self):
        f.write_new(self.path/'private/exec-state/r-00000000000000000000000000000000.json',b'{}');self.refuse()

    def test_unexpected_git_ref(self):
        f.write_new(self.path/'mixed/workspace/.git/refs/heads/main',b'0'*40+b'\n');self.refuse()

    def test_unexpected_native_marker(self):
        f.write_new(self.path/'mixed/workspace/py-direct/native-started.marker',b'STARTED\n');self.refuse()

    def test_shared_build_mismatch(self):
        self.output.write_bytes(b'changed synthetic build');self.refuse()

    def test_expired_reconciliation_authority(self):
        self.grant['scope']['expires_epoch']=int(time.time())+10;self.resign(self.grant);self.refuse()

    def test_wrong_purpose_grant(self):
        self.grant['kind']='NORMAL_RUN';self.grant_sha=self.put_grant(self.grant);self.refuse()

    def test_changed_input_even_with_resigned_grant(self):
        self.grant['inputs']['runtime'][0]='cpython-312';self.resign(self.grant);self.refuse()

    def test_declined_current_facts(self):
        self.facts='STOP';self.refuse()

    def test_busy_original_owner_lock(self):
        fd=c.open_private(self.path/'private/exec-state/owner.lock',os.O_RDWR)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);self.refuse()
        finally:os.close(fd)

    def test_drift_after_confirmation(self):
        def note(prompt):
            self.output.write_bytes(b'changed after confirmation');return self.facts
        with patch.object(l,'note',side_effect=note):self.refuse()

    def test_expiry_after_confirmation(self):
        now=int(time.time())
        def note(prompt):
            return self.facts
        # Once prompted, all further current checks see the expired grant.
        old=l.note
        clock=[now]
        def advance(prompt):
            clock[0]=self.grant['scope']['expires_epoch'];return old(prompt)
        with patch.object(l.time,'time',side_effect=lambda:clock[0]),patch.object(l,'note',side_effect=advance):
            self.refuse()

    def test_interrupted_save_append_never_retried(self):
        with patch.object(c,'append_journal',side_effect=OSError('synthetic append interruption')):
            with self.assertRaises(OSError):self.apply()
        self.assertTrue((self.path/'reconciliation.json').is_file())
        self.assertEqual((self.coord/c.JOURNAL).read_bytes(),self.original_ledger)
        with self.assertRaises(ValueError):self.apply()
        with self.assertRaises(ValueError):l.history(self.coord,{})
        self.assertEqual(c.read(self.path/'terminal.json'),self.end)

    def test_duplicate_disposition_refused(self):
        self.legal();ledger=(self.coord/c.JOURNAL).read_bytes()
        with self.assertRaises(ValueError):self.apply()
        self.assertEqual((self.coord/c.JOURNAL).read_bytes(),ledger)

    def test_retained_grant_required_for_later_history(self):
        self.legal();self.grant_path.unlink()
        with self.assertRaises((OSError,ValueError)):l.history(self.coord,{})

    def replace_same_bytes(self,path):
        other=path.with_name(path.name+'-synthetic-replacement')
        f.write_new(other,path.read_bytes());other.chmod(path.stat().st_mode&0o777);os.replace(other,path)

    def test_p3_same_byte_replacement_before_successor(self):
        self.legal();self.replace_same_bytes(self.output)
        with self.assertRaises(ValueError):l.history(self.coord,{})

    def test_low_level_new_run_without_full_preflight_refused(self):
        rec,_=self.legal()
        with self.assertRaises(ValueError):
            with c.new_run(self.coord,self.b.session,'r2',rec,self.b.session['inputs_sha256'],'f'*64):
                self.fail('unexpected new run')
        self.assertFalse((self.coord/'runs/r2').exists())

    def test_p3_before_preservation_even_after_new_run(self):
        self.legal();self.successor()
        original=w.preserve_outputs
        def changed(*args,**kwargs):
            self.replace_same_bytes(self.output)
            return original(*args,**kwargs)
        with patch.object(w,'preserve_outputs',side_effect=changed),self.assertRaises(ValueError):
            self.b.execute('r2')
        self.assertFalse((self.coord/'runs/r2/prior-generated').exists())
        self.assertEqual(self.client.calls,self.calls)

    def test_successor_archive_identity_and_later_live_outputs(self):
        self.legal();self.successor()
        identity=self.output.stat().st_ino
        self.assertEqual(self.b.execute('r2'),'COMPLETED')
        archive=self.coord/'runs/r2/prior-generated/go-project/bin/app'
        self.assertEqual(archive.stat().st_ino,identity)
        rec,outputs=l.history(self.coord,{})
        self.assertEqual(set(rec),{'r1','r2'})
        self.assertEqual(set(outputs),{'go-project/bin/app'})
        self.replace_same_bytes(archive)
        with self.assertRaises(ValueError):l.history(self.coord,{})

    def test_original_expiry_is_historical_not_current_authority(self):
        when=self.old['session']['expires_epoch']+1
        self.grant=self.make_grant(when);self.grant_sha=self.put_grant(self.grant)
        with patch.object(l.time,'time',return_value=when):
            self.legal()

    def test_normal_session_and_h1_grant_are_disjoint(self):
        with self.assertRaises(ValueError):
            l.LocalAdapter(self.root,self.coord,self.grant,self.grant_sha,self.newpkg,self.new_sha,self.grant_path)
        self.grant_sha=self.put_grant(self.old);self.refuse()

    def test_old_package_bytes_must_be_retained(self):
        (self.oldpkg/'repeatable_dev_control.py').write_bytes(b'changed inert bytes');self.refuse()

    def test_current_selected_input_refusal(self):
        with patch.object(l,'verify_pins',side_effect=ValueError('synthetic selected tool drift')):
            self.refuse()

    def test_p3_identity_drift_before_effect_intent(self):
        self.legal();self.successor()
        original=self.b.bind_run
        def changed(control,current):
            original(control,current)
            self.replace_same_bytes(self.output)
        with patch.object(self.b,'bind_run',side_effect=changed),self.assertRaises(ValueError):
            self.b.execute('r2')
        self.assertFalse((self.coord/'runs/r2/effect-intent.json').exists())
        self.assertFalse((self.coord/'runs/r2/prior-generated').exists())
        self.assertEqual(self.client.calls,self.calls)

    def test_busy_old_lock_blocks_later_history(self):
        self.legal()
        fd=c.open_private(self.path/'mixed/private/exec-state/owner.lock',os.O_RDWR)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises((ValueError,OSError)):
                l.history(self.coord,{})
        finally:os.close(fd)

    def test_torn_ledger_append_preserved(self):
        def interrupted(*args):
            with (self.coord/c.JOURNAL).open('ab') as stream:
                stream.write(b'{"partial":')
            raise OSError('inert torn append')
        with patch.object(c,'append_journal',side_effect=interrupted),self.assertRaises(OSError):
            self.apply()
        ledger=(self.coord/c.JOURNAL).read_bytes()
        self.assertTrue(ledger.endswith(b'{"partial":'))
        self.assertTrue((self.path/'reconciliation.json').is_file())
        with self.assertRaises((ValueError,OSError)):self.apply()
        self.assertEqual((self.coord/c.JOURNAL).read_bytes(),ledger)

    def test_pre_effect_successor_retains_h1_sample(self):
        self.legal();rec,_=self.successor()
        pre=copy.deepcopy(self.b.live)
        with c.new_run(self.coord,self.b.session,'r2',rec,self.b.session['inputs_sha256'],c.digest(pre),
                       verify_current=lambda:c.digest(pre),preflight_value=pre) as control:
            control.finish('UNKNOWN','a'*64)
        self.assertEqual(l.reconcile_prior(self.a,'r2'),'PROVEN_PRE_EFFECT_NO_START')
        self.assertEqual(set(l.history(self.coord,{})[0]),{'r1','r2'})
        self.replace_same_bytes(self.output)
        with self.assertRaises(ValueError):l.history(self.coord,{})

    def test_h1_entry_cannot_use_normal_modes(self):
        import repeatable_dev_observation as observation
        with patch.object(e,'bind_modules',return_value=(c,l,w,six,mixed)),patch.object(e,'__file__',str(self.newpkg/'repeatable_dev_entry.py')):
            common=['--package-sha256',self.new_sha,'--prepared-root',str(self.root),
                    '--bundle',str(self.grant_path),'--bundle-sha256',self.grant_sha]
            for command in (['preflight'],['run','--run-id','r2'],['reconcile','--run-id','r1'],
                            ['phase','--run-id','r2','--phase','SIX','--lock-fd','3']):
                with self.subTest(mode=command[0]),self.assertRaises(ValueError):
                    e.main(common+command)
        self.assertFalse((self.path/'reconciliation.json').exists())
        self.assertEqual(self.client.calls,self.calls)

    def test_lost_original_bundle_refused(self):
        self.old_path.unlink();self.refuse()

    def test_effectful_unknown_without_h1_still_refused(self):
        with self.assertRaises(ValueError):l.history(self.coord,{})
        self.assertFalse((self.path/'reconciliation.json').exists())

    def test_wrong_h1_run_refused(self):
        with self.assertRaises(ValueError):
            l.reconcile_h1(self.root,self.coord,'r2',self.grant_path,self.grant_sha,self.newpkg,self.new_sha)
        self.assertEqual((self.coord/c.JOURNAL).read_bytes(),self.original_ledger)

    def unresolved_pre_effect_successor(self):
        self.legal();rec,_=self.successor()
        pre=copy.deepcopy(self.b.live)
        with c.new_run(self.coord,self.b.session,'r2',rec,self.b.session['inputs_sha256'],c.digest(pre),
                       verify_current=lambda:c.digest(pre),preflight_value=pre) as control:
            control.finish('UNKNOWN','a'*64)
        return self.coord/'runs/r2'

    def legacy_confirmation_refusal(self,drift):
        path=self.unresolved_pre_effect_successor()
        ledger=(self.coord/c.JOURNAL).read_bytes()
        terminal=(path/'terminal.json').read_bytes()
        def changed(prompt):
            drift()
            return self.facts
        with patch.object(l,'note',side_effect=changed),self.assertRaises((ValueError,OSError)):
            l.reconcile_prior(self.a,'r2')
        self.assertFalse((path/'reconciliation.json').exists())
        self.assertEqual((self.coord/c.JOURNAL).read_bytes(),ledger)
        self.assertEqual((path/'terminal.json').read_bytes(),terminal)
        self.assertEqual(c.read(self.path/'terminal.json'),self.end)
        self.assertEqual(self.client.calls,self.calls)

    def test_b_h1_001_legacy_confirmation_same_byte_inode(self):
        self.legacy_confirmation_refusal(lambda:self.replace_same_bytes(self.output))

    def test_b_h1_001_legacy_confirmation_old_grant_loss(self):
        self.legacy_confirmation_refusal(lambda:self.grant_path.unlink())

    def successor_start_refusal(self,drift):
        self.legal();self.successor()
        previous=(self.coord/c.JOURNAL).read_bytes()
        original=self.b.bind_run
        def changed(control,current):
            original(control,current)
            drift()
        with patch.object(self.b,'bind_run',side_effect=changed),self.assertRaises((ValueError,OSError)):
            self.b.execute('r2')
        path=self.coord/'runs/r2'
        self.assertTrue((path/'start.json').is_file())
        self.assertFalse((path/'effect-intent.json').exists())
        self.assertFalse((path/'prior-generated').exists())
        self.assertFalse((path/'terminal.json').exists())
        rows=c.journal_rows(self.coord,c.domain_identity(self.coord))
        self.assertTrue((self.coord/c.JOURNAL).read_bytes().startswith(previous))
        self.assertEqual([(r['run_id'],r['kind']) for r in rows[-2:]],
                         [('r1','RECONCILED'),('r2','START')])
        self.assertEqual(c.read(self.path/'terminal.json'),self.end)
        self.assertEqual(self.client.calls,self.calls)

    def test_c_h1_001_old_lock_busy_after_start(self):
        fd=c.open_private(self.path/'mixed/private/exec-state/owner.lock',os.O_RDWR)
        try:
            self.successor_start_refusal(lambda:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB))
        finally:
            os.close(fd)

    def test_c_h1_001_old_grant_lost_after_start(self):
        self.successor_start_refusal(lambda:self.grant_path.unlink())

    def test_c_h1_001_old_receipt_drift_after_start(self):
        self.successor_start_refusal(lambda:(self.path/'g05.stdout').write_bytes(b'changed inert evidence'))

    def test_c_h1_001_current_immutable_check_after_start(self):
        changed=[False]
        def current():
            if changed[0]:
                raise ValueError('synthetic current selected input drift')
        with patch.object(self.b,'check_immutable',side_effect=current):
            self.successor_start_refusal(lambda:changed.__setitem__(0,True))
