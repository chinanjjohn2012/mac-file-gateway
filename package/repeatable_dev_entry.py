"""Rev1.8 candidate entry. Run only in an explicitly qualified/authorized session.

Bootstrap is a trusted, already selected base Python -B -I -S child process.
No sourcing, auto retry, installation or reset. Diagnostic never authorizes.
The service interpreter starts only after the parent has an exclusive run
record and the common resource lock. This is not an adversarial UID sandbox.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import importlib.metadata
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import types

PACKAGE_FILES = frozenset({'repeatable_dev_entry.py','repeatable_dev_local.py','repeatable_dev_observation.py',
    'repeatable_dev_control.py','repeatable_dev_fixtures.py','repeatable_dev_workflow.py',
    'clients/observe_dev003_six_rev15.py','clients/observe_dev003_mixed_rev15.py'})


def need(condition, message):
    if not condition:
        raise ValueError(message)


def private_dir(path):
    need(path.is_absolute() and path.resolve(strict=True)==path,'noncanonical package directory')
    st=path.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700,'unsafe package directory')


def private_raw(path, limit=2*1024**2):
    private_dir(path.parent)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        st=os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600 and 0<=st.st_size<=limit,'unsafe private input')
        with os.fdopen(fd,'rb',closefd=False) as file:
            raw=file.read(limit+1)
        def identity(s):
            return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        need(len(raw)==st.st_size and identity(st)==identity(os.fstat(fd))==identity(path.lstat()),'private input changed')
        return raw
    finally:
        os.close(fd)


def verify_package(root, expected_sha):
    private_dir(root); private_dir(root/'clients')
    raw=private_raw(root/'PACKAGE.sha256')
    need(hashlib.sha256(raw).hexdigest()==expected_sha,'package manifest mismatch')
    rows={}
    for line in raw.decode('ascii').splitlines():
        m=re.fullmatch(r'([0-9a-f]{64})  ([a-zA-Z0-9_./-]+)',line)
        need(m is not None and m[2] in PACKAGE_FILES and m[2] not in rows,'invalid package entry')
        rows[m[2]]=m[1]
    need(set(rows)==PACKAGE_FILES,'incomplete package')
    need({p.name for p in root.iterdir()}=={n for n in PACKAGE_FILES if '/' not in n}|{'clients','PACKAGE.sha256'},'unexpected package input')
    need({p.name for p in (root/'clients').iterdir()}=={Path(n).name for n in PACKAGE_FILES if '/' in n},'unexpected client input')
    for name,digest in rows.items():
        need(hashlib.sha256(private_raw(root/name)).hexdigest()==digest,'package source drift')
    return rows


def load_bundle(path, expected):
    raw=private_raw(path)
    need(hashlib.sha256(raw).hexdigest()==expected,'wrong approved bundle bytes')
    value=json.loads(raw)
    need(type(value) is dict,'invalid bundle')
    # Controller's canonical record digest equals the bytes supplied by A.
    encoded=(json.dumps(value,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False)+'\n').encode('ascii')
    need(raw==encoded,'noncanonical approved bundle')
    return value


def bind_modules(root, package_sha):
    rows=verify_package(root,package_sha)
    # Compile the bytes checked against the manifest, not a path-search
    # import (including a possibly installed package called clients).
    def load(name, rel):
        raw=private_raw(root/rel)
        need(hashlib.sha256(raw).hexdigest()==rows[rel], 'source changed before load')
        need(name not in sys.modules, 'module already loaded before qualification')
        module=types.ModuleType(name)
        module.__file__=str(root/rel)
        sys.modules[name]=module
        exec(compile(raw,module.__file__,'exec'),module.__dict__)
        return module
    load('repeatable_dev_observation','repeatable_dev_observation.py')
    c=load('repeatable_dev_control','repeatable_dev_control.py')
    load('repeatable_dev_fixtures','repeatable_dev_fixtures.py')
    workflow=load('repeatable_dev_workflow','repeatable_dev_workflow.py')
    local=load('repeatable_dev_local','repeatable_dev_local.py')
    six=load('_rev15_six','clients/observe_dev003_six_rev15.py')
    mixed=load('_rev15_mixed','clients/observe_dev003_mixed_rev15.py')
    verify_package(root,package_sha)
    return c,local,workflow,six,mixed


SERVICE_ENTRIES = {'pytest':'service_pytest','httpx2':'httpx2','uvicorn':'uvicorn','mcp':'mcp'}


def expected_service_runtime(adapter):
    """Only necessary roles, already bound by the approved input envelope."""
    inputs=adapter.inputs
    return {'executable':str(adapter.paths['service_python']),
            'prefix':str(adapter.paths['service_python'].parent.parent),
            'python_version':inputs['trusted_toolchain']['installations']['service_python']['version'],
            'cache_tag':inputs['runtime'][0], 'pytest_version':inputs['runtime'][2],
            'entries':{name:inputs['pins'][role]['resolved'] for name,role in SERVICE_ENTRIES.items()}}


def verify_service_runtime_witness(adapter,value):
    expected=expected_service_runtime(adapter)
    need(type(value) is dict and set(value)==set(expected)|{'loaded'}
         and all(value[k]==v for k,v in expected.items())
         and type(value['loaded']) is list and all(type(x) is str for x in value['loaded'])
         and len(value['loaded'])==len(set(value['loaded']))
         and set(value['loaded'])<=set(SERVICE_ENTRIES),
         'selected service runtime observation mismatch')


def observe_service_runtime(adapter):
    """Sample actual current interpreter and named module origins, never
    emulate sys.path/site or import an arbitrary candidate to establish trust.
    Called only inside the separately authorized ordinary phase process.
    Lookups are not claims about the full loaded graph or a child process.
    """
    need(sys.prefix!=sys.base_prefix,'wrong selected service venv')
    actual={'executable':sys.executable,'prefix':sys.prefix,
            'python_version':sys.version.split()[0],'cache_tag':sys.implementation.cache_tag,
            'entries':{},'loaded':[]}
    for name in SERVICE_ENTRIES:
        if name in sys.modules:
            origin=getattr(sys.modules[name],'__file__',None)
            actual['loaded'].append(name)
        else:
            spec=importlib.util.find_spec(name)
            origin=None if spec is None else spec.origin
        need(type(origin) is str and Path(origin).is_absolute(),'missing selected service package origin')
        actual['entries'][name]=str(Path(origin).resolve(strict=True))
    dist=importlib.metadata.distribution('pytest')
    need(str(Path(dist.locate_file('pytest/__init__.py')).resolve(strict=True))==actual['entries']['pytest'],
         'selected pytest distribution mismatch')
    actual['pytest_version']=dist.version
    verify_service_runtime_witness(adapter,actual)
    # Product source may already be loaded by the original client on a later
    # admission. A known foreign gateway module is never an installed-role
    # exception. The source tree itself is checked by check_immutable.
    source=adapter.prepared/'source/gateway'
    for name,module in tuple(sys.modules.items()):
        if name=='gateway' or name.startswith('gateway.'):
            origin=getattr(module,'__file__',None)
            need(type(origin) is str and Path(origin).is_absolute()
                 and Path(origin).resolve(strict=True).is_relative_to(source),
                 'observed protected product source shadow')
    return actual


def dispatch(control,adapter,root,package_sha,bundle_path,bundle_sha,phase):
    """One child, one phase. Parent retains lock; child inherits same lock FD."""
    c=__import__('repeatable_dev_control')
    need(control.phase==phase and phase in ('SIX','MIXED'),'wrong dispatch phase')
    grant=c.session_one_use(adapter.session)
    need(control.start.get('one_use')==grant and (grant is None or grant['run_id']==control.start['run_id']),
         'wrong prospective dispatch grant')
    adapter.check_immutable(); adapter.verify_phase_inputs(control,phase); verify_package(root,package_sha); control.reserve()
    local=__import__('repeatable_dev_local')
    sdk=local.sdk_input_shape(adapter.inputs)
    if sdk is not None and phase=='MIXED':
        local.verify_sdk_phase_records(control.path,control.start,'SIX')
    payload={'binding':control.binding(),'phase':phase,'parent_pid':os.getpid(),
             'lock_fd':control.lock_fd,'domain':control.domain,'begin':control.begin,
             'until':control.until,'phase_begin':control.phase_begin,
             'entry_sha256':c.digest(c.read(control.path/(phase.lower()+'-entry.json')))}
    c.save(control.path/(phase.lower()+'-dispatch.json'),payload)
    argv=[str(adapter.paths['service_python']),'-B','-I',str(root/'repeatable_dev_entry.py'),
          '--package-sha256',package_sha,'--prepared-root',str(adapter.prepared),
          '--bundle',str(bundle_path),'--bundle-sha256',bundle_sha,'phase',
          '--run-id',control.start['run_id'],'--phase',phase,'--lock-fd',str(control.lock_fd)]
    # Inherit interactive input/output; actual raw phase receipts are private
    # no-clobber files. No timeout signal/kill, retry or alternative invocation.
    child=subprocess.run(argv,cwd=adapter.prepared/'source',check=False,pass_fds=(control.lock_fd,))
    c.save(control.path/(phase.lower()+'-process.json'),{'binding':control.binding(),'raw':{'returncode':child.returncode}})
    need(child.returncode==0,'phase process failed; preserve unresolved run')
    witness=c.read(control.path/(phase.lower()+'-worker-start.json'))
    need(witness['binding']==control.binding() and witness['raw']['phase']==phase
         and type(witness['raw']['pid']) is int and witness['raw']['pid']>0,'phase worker evidence missing')
    verify_service_runtime_witness(adapter,witness['raw'].get('runtime_observation'))
    if sdk is not None:
        local.verify_sdk_phase_records(control.path,control.start,phase)
    control.reserve(0)


def worker(c,adapter,root,args,six,mixed):
    """Internal phase child; no independent authorization or run allocation."""
    fd=args.lock_fd
    run=adapter.coordinator/'runs'/args.run_id
    need(c.ID.fullmatch(args.run_id) is not None,'bad run ID')
    c.dir_identity(run)
    start=c.read_start(run); phase=args.phase
    grant=c.session_one_use(adapter.session)
    need(start.get('one_use')==grant and (grant is None or grant['run_id']==args.run_id),
         'wrong prospective worker grant')
    record=c.read(run/(phase.lower()+'-dispatch.json'))
    control=c.Run(run,start,c.domain_identity(adapter.coordinator))
    need(record['binding']==control.binding() and record['phase']==phase and record['parent_pid']==os.getppid() and record['lock_fd']==fd and record['domain']==control.domain,'dispatch mismatch')
    need(c.digest(adapter.session)==start['session_sha256'] and c.digest(adapter.inputs)==start['inputs_sha256'],'wrong phase session')
    need(c.digest(c.read(run/(phase.lower()+'-entry.json')))==record['entry_sha256'],'phase entry drift')
    st=os.fstat(fd)
    need([st.st_dev,st.st_ino]==control.domain['lock'],'inherited lock identity mismatch')
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    os.set_inheritable(fd,False)
    control.phase=phase; control.begin=record['begin']; control.until=record['until']; control.phase_begin=record['phase_begin']
    now=time.monotonic()
    need(control.begin<=control.phase_begin<=now and control.until<=control.begin+4800 and control.until>now,'invalid inherited budget')
    original_check=control.check_records
    def check():
        original_check()
        need(os.getppid()==record['parent_pid'] and [os.fstat(fd).st_dev,os.fstat(fd).st_ino]==control.domain['lock'],'parent/lock lost')
    control.check_records=check
    adapter.check_immutable(); adapter.verify_phase_inputs(control,phase); verify_package(root,args.package_sha256); control.reserve()
    need(Path(sys.executable)==adapter.paths['service_python'] and Path(sys.prefix)==adapter.paths['service_python'].parent.parent and sys.prefix!=sys.base_prefix,'wrong selected service interpreter')
    need(not os.path.lexists(run/'terminal.json'),'run already terminal')
    local=__import__('repeatable_dev_local')
    sdk=local.sdk_input_shape(adapter.inputs)
    if sdk is not None and phase=='MIXED':
        local.verify_sdk_phase_records(run,start,'SIX')
    observation=observe_service_runtime(adapter)
    c.save(run/(phase.lower()+'-worker-start.json'),{'binding':control.binding(),
           'raw':{'pid':os.getpid(),'phase':phase,'runtime_observation':observation}})
    sdk_prev=None
    sdk_objects=None
    if sdk is not None:
        sdk_prev=local.record_sdk_phase(control,phase,'START',None,
                                       local.sdk_runtime_sample(adapter))
        if phase=='SIX':
            def before_use(client,transport,http):
                nonlocal sdk_prev,sdk_objects
                need(sdk_objects is None,'duplicate SDK pre-use sample')
                adapter.check_immutable()
                sdk_objects={'mcp.client.session:ClientSession':client,
                             'mcp.client.streamable_http:streamable_http_client':transport,
                             'httpx2:AsyncClient':http}
                sample=local.sdk_runtime_sample(adapter,before_use=True,actual_objects=sdk_objects)
                sdk_prev=local.record_sdk_phase(control,phase,'PRE_USE',sdk_prev,sample)
            def check_loaded():
                need(sdk_objects is not None,'missing SDK pre-use sample')
                adapter.check_immutable()
                local.sdk_runtime_sample(adapter,before_use=True,actual_objects=sdk_objects)
            control.sdk_before_use=before_use
            control.sdk_check_loaded=check_loaded
    def admission(fresh=False,mixed_stage=None):
        adapter.verify_active_inputs(control,phase,fresh=fresh,mixed_stage=mixed_stage)
        observe_service_runtime(adapter)
        if sdk is not None:
            local.sdk_runtime_sample(adapter,before_use=phase=='SIX' and sdk_objects is not None,
                                     actual_objects=sdk_objects)
        control.reserve()
    control.admission_check=admission
    control.diagnostics_v11=True
    control.stop_recovery_v11=getattr(adapter,'stop_recovery_authorized',False)
    if control.stop_recovery_v11:
        local=__import__('repeatable_dev_local')
        original_bundle,session_record=local.stop_session_context(run,start,int(time.time()))
        need(original_bundle==adapter.bundle and session_record['bundle_path']==str(adapter.bundle_path),
             'wrong worker original stop session')
        old_admission=control.admission_check
        def bound_admission(fresh=False,mixed_stage=None):
            need(local.stop_session_context(run,start,int(time.time()))==(original_bundle,session_record),
                 'original stop session drift before request')
            old_admission(fresh=fresh,mixed_stage=mixed_stage)
        control.admission_check=bound_admission
    if phase=='SIX':
        six.run(control,adapter.prepared)
    else:
        c.qualified_phase_role_hashes(run,start,'SIX')
        mixed.run(control,adapter.prepared,six=vars(six),six_path=root/'clients/observe_dev003_six_rev15.py')
    observe_service_runtime(adapter)
    if sdk is not None:
        need(phase!='SIX' or sdk_objects is not None,'missing actual SDK pre-use proof')
        adapter.check_immutable()
        sample=local.sdk_runtime_sample(adapter,before_use=phase=='SIX',actual_objects=sdk_objects)
        local.record_sdk_phase(control,phase,'END',sdk_prev,sample)
    control.reserve(0)
    # FD remains held until normal child process exit; no explicit unlock.


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--package-sha256',required=True)
    p.add_argument('--prepared-root',required=True,type=Path)
    p.add_argument('--bundle',type=Path); p.add_argument('--bundle-sha256')
    sub=p.add_subparsers(dest='mode',required=True)
    sub.add_parser('diagnose')
    sub.add_parser('preflight')
    reconcile=sub.add_parser('reconcile'); reconcile.add_argument('--run-id',required=True)
    h1=sub.add_parser('reconcile-h1'); h1.add_argument('--run-id',required=True)
    s0q=sub.add_parser('qualify-s0-h')
    s0q.add_argument('--operation-evidence',type=Path)
    s0q.add_argument('--operation-sha256')
    s0=sub.add_parser('reconcile-s0-h'); s0.add_argument('--run-id',required=True)
    start=sub.add_parser('run'); start.add_argument('--run-id',required=True)
    child=sub.add_parser('phase'); child.add_argument('--run-id',required=True); child.add_argument('--phase',choices=('SIX','MIXED'),required=True); child.add_argument('--lock-fd',type=int,required=True)
    args=p.parse_args(argv)
    need(sys.flags.isolated and sys.dont_write_bytecode and (args.mode=='phase' or sys.flags.no_site),'use the exact trusted child interpreter flags')
    need(os.getuid()==os.geteuid()!=0 and os.getgid()==os.getegid(),'matching nonroot UID/GID required')
    os.umask(0o077)
    root=Path(__file__).resolve(strict=True).parent
    c,local,workflow,six,mixed=bind_modules(root,args.package_sha256)
    prepared=args.prepared_root; c.dir_identity(prepared)
    coord=prepared/'rev15-control'
    need(not root.is_relative_to(prepared/'source') and not root.is_relative_to(prepared/'workspace'),'package must stay outside source/workspace')
    if args.mode=='diagnose':
        # Read-only inventory, not an assertion that earlier work is safe.
        state=c.diagnose(coord) if os.path.lexists(coord) else {'status':'COORDINATOR_ABSENT_NOT_QUALIFIED'}
        print(json.dumps({'status':'DIAGNOSTIC_ONLY','legacy':local.legacy_inventory(prepared),'coordinator':state,'native':'NOT_RUN'},sort_keys=True))
        return 0
    need(args.bundle is not None and args.bundle_sha256 is not None,'separate actual session bundle required')
    bundle=load_bundle(args.bundle,args.bundle_sha256)
    if args.mode=='reconcile-h1':
        need(bundle.get('kind')==local.H1_GRANT,'H1 separate reconciliation-only grant required')
        result=local.reconcile_h1(prepared,coord,args.run_id,args.bundle,args.bundle_sha256,root,args.package_sha256)
        print('RECONCILIATION='+result+'; ORIGINAL_TERMINAL=UNKNOWN; NATIVE=NOT_RUN; NO_REPLAY')
        return 0
    if args.mode=='qualify-s0-h':
        need(set(bundle)=={'session','inputs','owner','qualification','legacy'},'exact original normal bundle required')
        if args.operation_evidence is None or args.operation_sha256 is None:
            print('S0_H_ACTUAL_QUALIFICATION=BLOCKED_ORIGINAL_OPERATION_UNRESOLVED; NATIVE=NOT_RUN; NO_WRITE')
            return 2
        try:
            candidate=local.s0_h_qualify(coord,args.bundle,args.bundle_sha256,args.operation_evidence,args.operation_sha256,root,args.package_sha256)
        except local.OriginalOperationUnresolved:
            print('S0_H_ACTUAL_QUALIFICATION=BLOCKED_ORIGINAL_OPERATION_UNRESOLVED; NATIVE=NOT_RUN; NO_WRITE')
            return 2
        print('S0_H_QUALIFICATION_CANDIDATE_ONLY SHA256='+candidate['candidate_sha256']+
              ' FACTS_SHA256='+candidate['facts_sha256']+' OBSERVED_EPOCH='+str(candidate['observed_epoch'])+
              ' NATIVE=NOT_RUN NO_WRITE')
        return 0
    if args.mode=='reconcile-s0-h':
        need(bundle.get('kind')==local.S0_H_GRANT,'S0-H separate disposition-only grant required')
        result=local.reconcile_s0_h(prepared,coord,args.run_id,args.bundle,args.bundle_sha256,root,args.package_sha256)
        print('RECONCILIATION='+result+'; ORIGINAL_TERMINAL=UNKNOWN; NATIVE=NOT_RUN; NO_REPLAY')
        return 0
    adapter=local.LocalAdapter(prepared,coord,bundle,args.bundle_sha256,root,args.package_sha256,args.bundle)
    adapter.package_check=lambda: verify_package(root,args.package_sha256)
    # New normal live entry never implicitly converts an old grant. The old
    # historical constructors and purpose-separated reconciliation stay disjoint.
    if args.mode in ('run','phase','preflight'):
        local.verify_sdk_authority(bundle,required=True)
        if args.mode in ('run','phase'):
            need(args.run_id==c.session_one_use(adapter.session)['run_id'],'wrong approved prospective run ID')
        adapter.enable_stop_recovery()
    if args.mode=='phase':
        worker(c,adapter,root,args,six,mixed); return 0
    adapter.check_immutable()
    need(Path(sys.executable)==adapter.paths['base_python'] and sys.version.split()[0]==adapter.inputs['trusted_toolchain']['installations']['base_python']['version'],'wrong trusted base interpreter or version')
    if args.mode=='reconcile':
        need(c.ID.fullmatch(args.run_id) is not None,'bad reconciliation ID')
        result=local.reconcile_prior(adapter,args.run_id)
        print('RECONCILIATION='+result+'; NATIVE=NOT_RUN; NO_REPLAY')
        return 0
    if args.mode=='preflight':
        live=adapter.preflight()
        workflow.bound_preflight(live,adapter.session,{'prepared_root':str(prepared),'six_path':str(root/'clients/observe_dev003_six_rev15.py')})
        import repeatable_dev_fixtures as fixtures
        need(fixtures.inspect_workspace(prepared/'workspace',adapter.inputs['expected_venv_sha256'],tuple(adapter.inputs['runtime']),o1=c.observation.is_o1(adapter.inputs))==live['prior_outputs'],'unreconciled fixture output')
        print('PREFLIGHT_CANDIDATE_ONLY; NATIVE=NOT_RUN; NO_RUN_RECORD_CREATED')
        return 0
    need(c.ID.fullmatch(args.run_id) is not None,'invalid requested run ID')
    adapter.requested_run_id=args.run_id
    need(sys.stdin.isatty(),'personal initiation required')
    need(input(f"ACTION_REQUIRED run={args.run_id} phase=SETUP: only for the exact separately qualified and currently authorized session. Literal CONTINUE or STOP; other text/empty/EOF does not admit: ")=='CONTINUE','operator stopped')
    six_ns=dict(vars(six)); mixed_ns=dict(vars(mixed))
    six_ns['run']=lambda control,prepared_root: dispatch(control,adapter,root,args.package_sha256,args.bundle,args.bundle_sha256,'SIX')
    mixed_ns['run']=lambda control,prepared_root,**kw: dispatch(control,adapter,root,args.package_sha256,args.bundle,args.bundle_sha256,'MIXED')
    result=workflow.execute(coord,adapter.session,args.run_id,prepared,adapter.inputs['expected_venv_sha256'],adapter.inputs['tools_sha256'],tuple(adapter.inputs['runtime']),adapter,six_ns,mixed_ns,root/'clients/observe_dev003_six_rev15.py')
    print('DEV_OBSERVATION='+result)
    return 0 if result=='COMPLETED' else (3 if result==local.STOP_KIND else 2)


if __name__=='__main__':
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except BaseException as exc:
        # Never expose arbitrary exception class names/messages/tracebacks.
        category=next((kind.__name__ for kind in (OSError,ValueError,KeyError,RuntimeError,EOFError,
            FileNotFoundError,PermissionError,TimeoutError,TypeError,AssertionError,KeyboardInterrupt,
            ExceptionGroup,BaseExceptionGroup) if type(exc) is kind),'OTHER')
        print('STOP_PRESERVE: '+category,file=sys.stderr)
        raise SystemExit(2)
