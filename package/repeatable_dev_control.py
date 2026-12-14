"""Rev1.5 development control core. No launcher, product import or native grant.

Only a trusted, independently qualified adapter may use this module on an
approved host. Tests use disposable synthetic directories, never the Mac.
One fixed coordinator per physical resource domain, shared across sessions.
The coordinator and persistent lock must be provisioned separately, once;
never recreate them to recover a lost/uncertain history. No hostile-UID claim.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
from contextlib import contextmanager
import repeatable_dev_observation as observation

DESIGN = observation.DESIGN
HEAD = "033827f02aa63ea39bac962bab80d17d58760caa"
TREE = "102cdd23d1fdaf2889761fd146cde67c9f851965"
CAPS = {"SETUP": 900, "SIX": 2700, "MIXED": 1200}
SIX_FILES = frozenset(["client-start.json", "client-terminal.json"] + [
    f"{route}-S{i}.json" for route in ("Direct", "REST", "MCP") for i in range(1, 7)])
MIXED_FILES = frozenset(["mixed-start.json", "mixed-terminal.json", "mixed-native-s1.json",
    "mixed-owner-before.json", "mixed-owner-during.json", "mixed-owner-after-git.json",
    "mixed-owner-after.json"] + [f"mixed-{phase}-{kind}.json"
    for phase in ("before", "during", "after")
    for kind in ("git", "read-before", "write", "read-after")])
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")
CHILD_ROLE_PROFILE = observation.PROFILE
LEGACY_CHILD_ROLE_PROFILE = "operator-trusted-installed-v2"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def canonical_bytes(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True,
                       separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")


def digest(value):
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def is_digest(value):
    return type(value) is str and HEX.fullmatch(value) is not None


def dir_identity(path):
    require(isinstance(path, Path) and path.is_absolute() and path != Path("/")
            and path.resolve(strict=True) == path, "noncanonical directory")
    s = path.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.geteuid()
            and stat.S_IMODE(s.st_mode) == 0o700, "not private directory")
    return [s.st_dev, s.st_ino]


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def open_private(path, flags):
    dir_identity(path.parent)
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
    try:
        s = os.fstat(fd)
        live = path.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid()
                and stat.S_IMODE(s.st_mode) == 0o600 and s.st_nlink == 1
                and (s.st_dev, s.st_ino) == (live.st_dev, live.st_ino), "unsafe record")
        return fd
    except BaseException:
        os.close(fd)
        raise


def read(path):
    fd = open_private(path, os.O_RDONLY)
    with os.fdopen(fd, "rb") as f:
        raw = f.read(2 * 1024 * 1024 + 1)
        require(len(raw) <= 2 * 1024 * 1024, "record too large")
    value = json.loads(raw)
    require(type(value) is dict and canonical_bytes(value) == raw, "invalid record")
    return value


def save(path, value):
    raw = canonical_bytes(value)
    fd = open_private(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    fsync_dir(path.parent)


def file_identity(path):
    fd = open_private(path, os.O_RDONLY)
    try:
        st = os.fstat(fd)
        return [st.st_dev, st.st_ino]
    finally:
        os.close(fd)


JOURNAL = 'run-ledger.jsonl'


def domain_identity(coordinator):
    # The independently retained append-only ledger must already exist. It
    # is never implicitly created, truncated, or replaced during admission.
    return {"root": dir_identity(coordinator), "runs": dir_identity(coordinator / "runs"),
            "lock": file_identity(coordinator / "owner.lock"),
            "journal": file_identity(coordinator / JOURNAL)}


def journal_rows(coordinator, domain):
    """Read canonical chained entries; partial append or replacement refuses.

    No cumulative attempt count gate. The log is separate from run folders;
    it detects ordinary evidence loss, not adversarial same-UID rewriting.
    """
    require(domain_identity(coordinator)==domain,'ledger domain drift')
    fd=open_private(coordinator/JOURNAL,os.O_RDONLY)
    records=[]; previous='0'*64
    with os.fdopen(fd,'rb') as stream:
        st=os.fstat(stream.fileno())
        require([st.st_dev,st.st_ino]==domain['journal'],'ledger identity drift')
        while True:
            raw=stream.readline(2*1024**2+1)
            if not raw:break
            require(len(raw)<=2*1024**2 and raw.endswith(b'\n'),'incomplete ledger append')
            row=json.loads(raw)
            require(type(row) is dict and canonical_bytes(row)==raw
                    and set(row)=={'domain','previous','run_id','kind','record_sha256','run_identity'}
                    and row['domain']==domain and row['previous']==previous
                    and type(row['run_id']) is str and ID.fullmatch(row['run_id'])
                    and row['kind'] in ('START','EFFECTS','SEALED','TERMINAL','RECONCILED')
                    and is_digest(row['record_sha256'])
                    and type(row['run_identity']) is list and len(row['run_identity'])==2
                    and all(type(n) is int for n in row['run_identity']), 'invalid ledger record')
            records.append(row);previous=digest(row)
        after=os.fstat(stream.fileno())
        require((st.st_size,st.st_mtime_ns,st.st_ctime_ns)==(after.st_size,after.st_mtime_ns,after.st_ctime_ns)
                and domain_identity(coordinator)==domain,'ledger changed during read')
    return records


def append_journal(coordinator, domain, run_id, kind, record_sha256, run_identity):
    # Call only while holding the fixed domain's exclusive lock. A torn
    # append is retained and rejected, never repaired into an unused ID.
    records=journal_rows(coordinator,domain)
    row={'domain':domain,'previous':digest(records[-1]) if records else '0'*64,
         'run_id':run_id,'kind':kind,'record_sha256':record_sha256,'run_identity':run_identity}
    fd=open_private(coordinator/JOURNAL,os.O_WRONLY|os.O_APPEND)
    try:
        st=os.fstat(fd)
        require([st.st_dev,st.st_ino]==domain['journal'],'ledger identity drift')
        raw=canonical_bytes(row);written=0
        while written<len(raw):
            n=os.write(fd,raw[written:]);require(n>0,'ledger append failed');written+=n
        os.fsync(fd)
    finally:os.close(fd)
    fsync_dir(coordinator)
    return row


def ledger_inventory(coordinator):
    domain=domain_identity(coordinator);entries={}
    for row in journal_rows(coordinator,domain):
        rid=row['run_id'];kind=row['kind']
        if kind=='START':
            require(rid not in entries,'duplicate ledger run ID')
            entries[rid]={kind:row}
        else:
            require(rid in entries and rid==next(reversed(entries)),'out of order ledger record')
            entry=entries[rid]
            require(kind not in entry and row['run_identity']==entry['START']['run_identity']
                    and 'RECONCILED' not in entry,'ledger run drift')
            require(kind not in ('EFFECTS','SEALED') or 'TERMINAL' not in entry,'effects/proof after terminal')
            require(kind!='SEALED' or 'EFFECTS' in entry,'proof before effect intent')
            entry[kind]=row
    require({p.name for p in (coordinator/'runs').iterdir()}==set(entries),'history inventory loss or fork')
    for rid,entry in entries.items():
        path=coordinator/'runs'/rid
        require(dir_identity(path)==entry['START']['run_identity'],'historical run directory replaced')
        start=read_start(path)
        require(digest(start)==entry['START']['record_sha256'],'historical start drift')
        for kind,name in (('EFFECTS','effect-intent.json'),('SEALED','run-proof.json'),('TERMINAL','terminal.json'),('RECONCILED','reconciliation.json')):
            present=os.path.lexists(path/name)
            require(present==(kind in entry),'historical ledger/record mismatch: '+name)
            if present:
                value=read(path/name)
                require(digest(value)==entry[kind]['record_sha256'],'historical ledger proof drift: '+name)
        if 'EFFECTS' in entry:
            intent=read(path/'effect-intent.json')
            require(intent=={'binding':run_binding(start),'kind':'BEFORE_ANY_EFFECT'},'wrong effect intent')
        if 'TERMINAL' in entry:
            historical_records(path)
        if 'RECONCILED' in entry:
            resolution_record(path,start,entry)
    return entries


def run_binding(start):
    return {'run_id':start['run_id'],'start_sha256':digest(start),'session_sha256':start['session_sha256']}


def resolution_record(path,start,entry):
    value=read(path/'reconciliation.json')
    end=read(path/'terminal.json') if 'TERMINAL' in entry else None
    require(end is None or end['terminal']=='UNKNOWN','cannot rewrite a known terminal')
    require(set(value)=={'binding','raw'} and value['binding']==run_binding(start)
            and type(value['raw']) is dict,'wrong reconciliation binding')
    raw=value['raw']
    require(raw.get('original_terminal_sha256')==(digest(end) if end is not None else None)
            and raw.get('original_start_sha256')==digest(start)
            and raw.get('kind') in ('PROVEN_PRE_EFFECT_NO_START','ORIGINAL_SEALED_KNOWN_OUTCOME','STOPPED_PREFIX_EFFECTS_COMPATIBLE_H1','STOPPED_SIX_ZERO_COMPATIBLE_S0_H')
            and type(raw.get('outputs')) is dict,'invalid reconciliation evidence')
    if raw['kind']=='STOPPED_PREFIX_EFFECTS_COMPATIBLE_H1':
        local=sys.modules.get('repeatable_dev_local')
        require(local is not None,'H1 manifest-bound local verifier unavailable')
        local.h1_resolution_shape(path,start,entry,raw)
    elif raw['kind']=='STOPPED_SIX_ZERO_COMPATIBLE_S0_H':
        local=sys.modules.get('repeatable_dev_local')
        require(local is not None,'S0-H manifest-bound local verifier unavailable')
        local.s0_h_resolution_shape(path,start,entry,raw)
    return value


# V1.1 only: one prospective event. Preserve the old repeatable DEV schema.
# The existing session digest and append-only START ledger bind consumption.
ONE_USE_DESIGN = "be0f8d669c93d8fbcc1454a1ed05bb9fe7db6029"
ONE_USE_APPROVAL = re.compile(r"https://github\.com/chinanjjohn2012/mac-file-gateway/pull/119#issuecomment-[1-9][0-9]{0,19}\Z")


def one_use_grant(value):
    require(type(value) is dict and set(value)=={'design','run_id','approval_ref'}
            and value['design']==ONE_USE_DESIGN
            and type(value['run_id']) is str and ID.fullmatch(value['run_id'])
            and type(value['approval_ref']) is str and ONE_USE_APPROVAL.fullmatch(value['approval_ref']),
            'invalid prospective one-use grant')
    return value


def session_one_use(session):
    return one_use_grant(session['one_use']) if 'one_use' in session else None


def check_one_use_preflight(session, value):
    """Read-only schema and session/input binding, also under START lock."""
    grant=session_one_use(session)
    inputs=value.get('inputs') if type(value) is dict else None
    prospective=type(inputs) is dict and 'sdk_identity' in inputs
    require(prospective==(grant is not None),'prospective SDK session requires exact one-use grant')
    if grant is None:
        require(value is None or 'one_use' not in value,'mixed legacy/one-use preflight')
        return None
    sdk=inputs['sdk_identity']
    require(type(sdk) is dict and sdk.get('profile') in ('RC119_MCP_IDENTITY_V1','RC119_MCP_IDENTITY_V2_SPLIT_TYPES')
            and sdk.get('design')==ONE_USE_DESIGN and value.get('sdk_preflight')==sdk
            and value.get('one_use')==grant and digest(inputs)==session['inputs_sha256']
            and all(value.get(k)==session[k] for k in
                    ('inputs_sha256','host_sha256','qualification_sha256','owner_decision_sha256')),
            'prospective preflight/session identity mismatch')
    return grant


def refuse_consumed_one_use(coordinator, entries, session_sha, grant):
    """Called while the existing physical coordinator lock is held."""
    if grant is None:
        return
    for rid in entries:
        prior=read_start(coordinator/'runs'/rid)
        old=prior.get('one_use')
        require(prior['session_sha256']!=session_sha
                and (old is None or old['approval_ref']!=grant['approval_ref']),
                'prospective session or Owner approval already consumed')


def valid_session(session, coordinator, now):
    keys = {"design", "head", "tree", "uid", "host_sha256", "coordinator",
            "coordinator_identity", "inputs_sha256", "qualification_sha256",
            "owner_decision_sha256", "expires_epoch", "risk_accepted"}
    require(type(session) is dict and set(session) in (keys,keys|{'one_use'}), "invalid session fields")
    session_one_use(session)
    require(session["design"] == DESIGN and session["head"] == HEAD and session["tree"] == TREE,
            "source/contract mismatch")
    require(type(session["uid"]) is int and session["uid"] == os.geteuid() != 0
            and os.getuid() == os.geteuid(), "wrong UID")
    require(session["coordinator"] == str(coordinator)
            and session["coordinator_identity"] == domain_identity(coordinator), "wrong coordinator")
    require(all(is_digest(session[k]) for k in ("host_sha256", "inputs_sha256",
            "qualification_sha256", "owner_decision_sha256")), "missing identity binding")
    require(session["risk_accepted"] is True and type(session["expires_epoch"]) is int
            and now + 300 <= session["expires_epoch"], "risk/expiry gate")
    return digest(session)


def read_start(p):
    dir_identity(p)
    require(ID.fullmatch(p.name), "invalid historical run ID")
    start = read(p / "start.json")
    keys={"run_id", "session_sha256", "started_epoch", "expires_epoch",
          "inputs_sha256", "preflight_sha256", "prior_effects_sha256"}
    require(set(start) in (keys,keys|{'one_use'})
            and type(start["started_epoch"]) is int and type(start["expires_epoch"]) is int
            and 0 < start["expires_epoch"] - start["started_epoch"] <= 4800
            and all(is_digest(start[k]) for k in ("session_sha256", "inputs_sha256",
                    "preflight_sha256", "prior_effects_sha256")) and start['run_id']==p.name, "invalid start record")
    if 'one_use' in start:
        require(one_use_grant(start['one_use'])['run_id']==start['run_id'],'wrong recorded one-use run')
    return start


def historical_records(p):
    start=read_start(p)
    end=read(p/'terminal.json')
    end_keys = {"run_id", "start_sha256", "session_sha256", "terminal", "phase", "evidence_sha256"}
    require(end_keys<=set(end)<=end_keys|{'effects_sha256','proof_sha256'}
            and all(is_digest(end[k]) for k in set(end)-end_keys)
            and start["run_id"] == p.name and end["run_id"] == p.name
            and end["start_sha256"] == digest(start) and end["session_sha256"] == start["session_sha256"]
            and end["phase"] in CAPS and is_digest(end["evidence_sha256"])
            and end["terminal"] in ("COMPLETED", "FAILED", "UNKNOWN", "STOPPED_AT_SIX_CHECKPOINT")
            and (end["terminal"] != "COMPLETED" or end["phase"] == "MIXED")
            and (end["terminal"]!="STOPPED_AT_SIX_CHECKPOINT" or
                 (end["phase"]=="SIX" and set(end)==end_keys|{'effects_sha256','proof_sha256'})), "invalid terminal record")
    return start, end


def check_history(coordinator, reconciled):
    """Require every independently recorded ID and qualified prior effect."""
    require(type(reconciled) is dict, "missing history reconciliation")
    actual={};h1=False
    for rid,entry in ledger_inventory(coordinator).items():
        path=coordinator/'runs'/rid;start=read_start(path)
        end=read(path/'terminal.json') if 'TERMINAL' in entry else None
        evidence=reconciled.get(rid)
        if 'RECONCILED' in entry:
            resolved=resolution_record(path,start,entry)
            if resolved['raw']['kind'] in ('STOPPED_PREFIX_EFFECTS_COMPATIBLE_H1','STOPPED_SIX_ZERO_COMPATIBLE_S0_H'):
                h1=True
            if resolved['raw']['kind']=='ORIGINAL_SEALED_KNOWN_OUTCOME' and 'SEALED' in entry:
                if read(path/'run-proof.json')['raw'].get('terminal')=='STOPPED_AT_SIX_CHECKPOINT':h1=True
            require(evidence=={'terminal_sha256':digest(end) if end is not None else None,
                               'effects_sha256':digest(resolved['raw']),
                               'reconciliation_sha256':digest(resolved)},'reconciliation evidence drift')
        else:
            # Missing terminal is deliberately unresolved, not reusable.
            if end is None:raise FileNotFoundError('unresolved historical run')
            require(end['terminal'] in ('COMPLETED','FAILED','STOPPED_AT_SIX_CHECKPOINT'), 'unknown historical run')
            if end['terminal']=='STOPPED_AT_SIX_CHECKPOINT':h1=True
            require(type(evidence) is dict and set(evidence)=={'terminal_sha256','effects_sha256'}
                    and evidence['terminal_sha256']==digest(end) and is_digest(evidence['effects_sha256']), 'prior effects not reconciled')
        actual[rid]=evidence
    require(actual==reconciled,'history inventory mismatch')
    if h1:
        local=sys.modules.get('repeatable_dev_local')
        require(local is not None,'H1 full history verifier unavailable')
        return local.h1_checked_history(coordinator,reconciled)
    return None


@contextmanager
def coordinator_lock(coordinator, *, readonly=False, retain_fd=False):
    identity = domain_identity(coordinator)
    fd = open_private(coordinator / "owner.lock", os.O_RDONLY if readonly else os.O_RDWR)
    try:
        fcntl.flock(fd, (fcntl.LOCK_SH if readonly else fcntl.LOCK_EX) | fcntl.LOCK_NB)
        require(domain_identity(coordinator) == identity and
                [os.fstat(fd).st_dev, os.fstat(fd).st_ino] == identity["lock"], "lock identity drift")
        yield (identity, fd) if retain_fd else identity
    finally:
        os.close(fd)


def diagnose(coordinator):
    """Repeatable read-only inventory, explicitly not actual eligibility or consent."""
    result = {"status": "DIAGNOSTIC_ONLY", "runs": {}, "native": "NOT_RUN"}
    try:
        with coordinator_lock(coordinator, readonly=True):
            ledger_inventory(coordinator)
            for path in sorted((coordinator / "runs").iterdir()):
                try:
                    _, end = historical_records(path)
                    result["runs"][path.name] = {"terminal": end["terminal"], "terminal_sha256": digest(end)}
                except (OSError, ValueError):
                    result["runs"][path.name] = {"terminal": "UNRESOLVED"}
    except BlockingIOError:
        result["status"] = "ACTIVE_OR_BUSY"
    except (OSError, ValueError):
        result["status"] = "DIAGNOSTIC_BLOCKED"
    return result


def child_role_inputs(path, start, *, historical=False):
    """Use the exact already authorized run input, not the current environment.

    Legacy records keep their original evidence grade; actual new adapter
    admission requires CHILD_ROLE_PROFILE. No fallback from a missing record.
    """
    value=read(path/'preflight.json')
    require(set(value)=={'binding','raw'} and value['binding']==run_binding(start)
            and type(value['raw']) is dict, 'child role preflight binding missing')
    pre=value['raw']; inputs=pre['inputs']
    require(digest(pre)==start['preflight_sha256'] and type(inputs) is dict
            and digest(inputs)==start['inputs_sha256']
            and pre['inputs_sha256']==start['inputs_sha256'], 'child role preflight drift')
    if 'trusted_toolchain' not in inputs:
        # Retained old history and inert generic controller T0 only. The real
        # LocalAdapter never admits an input without its exact current profile.
        return None
    profile=inputs['trusted_toolchain']
    require(type(profile) is dict, 'invalid trusted profile')
    if historical and profile.get('kind')=='operator-trusted-installed-v1':
        return None
    if historical and profile.get('kind')==LEGACY_CHILD_ROLE_PROFILE:
        return inputs
    require(profile.get('kind')==CHILD_ROLE_PROFILE, 'stale child role profile')
    if profile.get('kind')==observation.PROFILE:
        require(observation.is_o1(inputs),'wrong O1 design binding')
    return inputs


def child_roles(name):
    if re.fullmatch(r'(Direct|REST|MCP)-S3\.json',name):
        return ('pipenv','pipenv_interpreter','pipenv_entry','s3_python','s3_pytest')
    if re.fullmatch(r'(Direct|REST|MCP)-S1\.json',name) or name=='mixed-native-s1.json':
        return ('service_python','service_pytest')
    return ()


def expected_child_roles(inputs,name):
    roles=child_roles(name)
    require(bool(roles),'unknown child role receipt')
    pins=inputs['pins']; installations=inputs['trusted_toolchain']['installations']
    versions={'service_pytest':inputs['runtime'][2],'s3_pytest':inputs['runtime'][3],
              'pipenv_entry':installations['pipenv']['version']}
    return {role:{'path':pins[role]['resolved' if role=='pipenv' else 'path'],
                  'resolved':pins[role]['resolved'],
                  'version':versions[role] if role in versions else installations[role]['version']}
            for role in roles}


def observed_child_shape(value,start,recorded_epoch,roles):
    def text(v,minimum=1,maximum=2000):
        return type(v) is str and minimum<=len(v.strip())<=maximum and not any(ord(ch)<32 for ch in v)
    return (type(value) is dict and set(value)=={'method','child_pid','observed_epoch','source','roles'}
            and value['method']=='same-child-observed'
            and type(value['child_pid']) is int and value['child_pid']>0
            and type(value['observed_epoch']) is int
            and start['started_epoch']<=value['observed_epoch']<=recorded_epoch<=start['expires_epoch']
            and text(value['source'],20) and type(value['roles']) is dict
            and set(value['roles'])==set(roles)
            and all(type(row) is dict and set(row)=={'path','resolved','version'}
                    and text(row['path']) and Path(row['path']).is_absolute()
                    and text(row['resolved']) and Path(row['resolved']).is_absolute()
                    and text(row['version'],maximum=200) for row in value['roles'].values()))


def successful_child_receipt(name,raw):
    if not child_roles(name):
        return False
    result=raw.get('result')
    return (type(result) is dict and result.get('status')=='exited'
            and result.get('executed') is True and type(result.get('exit_code')) is int
            and result['exit_code']==0 and (name=='mixed-native-s1.json'
                                           or raw.get('observed_success') is True))


def failed_child_receipt(name,raw):
    """Candidate original nonzero; the full O1 and workflow oracles still apply."""
    if not child_roles(name):
        return False
    result=raw.get('result')
    return (type(result) is dict and result.get('status')=='exited'
            and result.get('executed') is True and type(result.get('exit_code')) is int
            and result['exit_code']>0 and (name=='mixed-native-s1.json'
                                         or raw.get('observed_success') is False))


def qualified_child_role_hash(path,start,inputs,name,*,nonzero=False):
    require(not nonzero or observation.is_o1(inputs),'nonzero proof requires O1')
    binding=run_binding(start)
    raw=read(path/name)
    predicate=failed_child_receipt if nonzero else successful_child_receipt
    require(set(raw)=={'binding','raw'} and raw['binding']==binding and type(raw['raw']) is dict
            and predicate(name,raw['raw']),'missing original child receipt of required exit class')
    row=read(path/('child-role-'+name))
    require(set(row)=={'binding','raw'} and row['binding']==binding and type(row['raw']) is dict,
            'wrong child role run binding')
    proof=row['raw']
    if observation.is_o1(inputs):
        require(set(proof)=={'receipt','receipt_sha256','inputs_sha256','recorded_epoch','status','observation'}
                and proof['receipt']==name and proof['receipt_sha256']==digest(raw)
                and proof['inputs_sha256']==start['inputs_sha256']
                and proof['status']==('AUTOMATIC_LAUNCH_MATCH_NONZERO' if nonzero else 'AUTOMATIC_OBSERVED_MATCH')
                and type(proof['observation']) is dict,'unqualified O1 proof')
        actual=observation.qualify(inputs,start,name,path,binding,raw['raw'],proof['observation']['window'],
                                   proof['recorded_epoch'],**({'nonzero':True} if nonzero else {}))
        require(proof['observation']==actual,'O1 observation/receipt drift')
        return digest(row)
    expected=expected_child_roles(inputs,name)
    require(set(proof)=={'receipt','receipt_sha256','inputs_sha256','recorded_epoch','status','observation'}
            and proof['receipt']==name and proof['receipt_sha256']==digest(raw)
            and proof['inputs_sha256']==start['inputs_sha256']
            and type(proof['recorded_epoch']) is int and proof['status']=='OPERATOR_OBSERVED_MATCH'
            and observed_child_shape(proof['observation'],start,proof['recorded_epoch'],expected)
            and proof['observation']['roles']==expected, 'unqualified child role evidence: '+name)
    return digest(row)


def qualified_phase_role_hashes(path,start,phase,*,historical=False):
    """Rebind successes and the affected O1 nonzero before sealing/reuse.

    Unknown runs are not repaired. Older non-O1 failure proofs retain their
    original schema; an O1 known failure without its launch proof is refused.
    """
    inputs=child_role_inputs(path,start,historical=historical)
    if inputs is None:return {}
    require(phase in ('SIX','MIXED'),'unknown child role phase')
    binding=run_binding(start)
    def bound(name):
        row=read(path/name)
        require(set(row)=={'binding','raw'} and row['binding']==binding
                and type(row['raw']) is dict,'wrong child role run binding')
        return row
    terminal=bound('client-terminal.json' if phase=='SIX' else 'mixed-terminal.json')['raw']
    require(terminal.get('terminal') in ('COMPLETED','FAILED'),'phase lacks known terminal for child role qualification')
    if phase=='SIX':
        count=terminal.get('observed_success_count')
        require(type(count) is int and (count==18 if terminal['terminal']=='COMPLETED' else 0<=count<18),
                'invalid qualified SIX count')
        ordered=[f'{route}-S{i}.json' for i in range(1,7) for route in ('Direct','REST','MCP')]
        names=ordered[:count]
        failed_name=ordered[count] if terminal['terminal']=='FAILED' else None
    else:
        names=['mixed-native-s1.json'] if terminal['terminal']=='COMPLETED' else []
        failed_name='mixed-native-s1.json' if terminal['terminal']=='FAILED' else None
    hashes={}
    for name in names:
        if not child_roles(name):continue
        hashes['child-role-'+name]=qualified_child_role_hash(path,start,inputs,name)
    if observation.is_o1(inputs) and failed_name is not None and child_roles(failed_name):
        hashes['child-role-'+failed_name]=qualified_child_role_hash(path,start,inputs,failed_name,nonzero=True)
    return hashes


class Run:
    def __init__(self, path, start, domain):
        self.path = path
        self.start = start
        self.domain = domain
        self.path_id = dir_identity(path)
        self.start_hash = digest(start)
        self.phase = "SETUP"
        self.begin = time.monotonic()
        self.until = self.begin + max(0, start["expires_epoch"] - time.time())
        self.phase_begin = self.begin
        self.closed = False

    def binding(self):
        return {"run_id": self.start["run_id"], "start_sha256": self.start_hash,
                "session_sha256": self.start["session_sha256"]}

    def check_records(self):
        require(not self.closed and domain_identity(self.path.parent.parent) == self.domain
                and dir_identity(self.path) == self.path_id
                and digest(self.start) == self.start_hash
                and digest(read(self.path / "start.json")) == self.start_hash, "run/domain drift")

    def begin_effects(self):
        """Durable intent before any fixture/state/foreign action, parent only."""
        self.reserve()
        require(self.phase=='SETUP','wrong effect-intent phase')
        h1_admission=getattr(self,'h1_pre_effect_check',None)
        if h1_admission is not None:
            h1_admission()
            self.reserve()
        value={'binding':self.binding(),'kind':'BEFORE_ANY_EFFECT'}
        save(self.path/'effect-intent.json',value)
        append_journal(self.path.parent.parent,self.domain,self.start['run_id'],'EFFECTS',digest(value),self.path_id)

    def reserve(self, seconds=300, *, after_child_observation=None):
        self.check_records()
        now = time.monotonic()
        require(not self.closed and time.time() + seconds <= self.start["expires_epoch"]
                and now + seconds <= self.until
                and now + seconds <= self.phase_begin + CAPS[self.phase], "budget/terminal gate")
        # The unchanged MIXED client saves the child result even in its
        # exceptional finally path. Never request evidence or raise for
        # qualification from that raw save. Its next positive budget gate
        # (after the original overlap oracle, before any after-group effect)
        # must instead qualify the completed child. No prompt during cleanup
        # or zero-second preservation checks.
        if (seconds>0 and self.phase=="MIXED"
                and os.path.lexists(self.path/'mixed-native-s1.json')
                and not os.path.lexists(self.path/'mixed-terminal.json')):
            name='mixed-native-s1.json'
            row=read(self.path/name)
            require(set(row)=={'binding','raw'} and row['binding']==self.binding()
                    and type(row['raw']) is dict,'wrong mixed child receipt')
            if successful_child_receipt(name,row['raw']):
                inputs=child_role_inputs(self.path,self.start)
                if inputs is not None:
                    if not os.path.lexists(self.path/('child-role-'+name)):
                        self.record_child_roles(name,row['raw'])
                        # A live admission supplies its existing input verifier.
                        # The operator prompt can outlast the initial sample;
                        # recheck actual protected inputs before returning.
                        if after_child_observation is not None:
                            after_child_observation()
                    qualified_child_role_hash(self.path,self.start,inputs,name)
                    self.check_records()
                    now=time.monotonic()
                    require(time.time()+seconds<=self.start['expires_epoch']
                            and now+seconds<=self.until
                            and now+seconds<=self.phase_begin+CAPS[self.phase], 'budget/terminal gate')

    def begin_child_observation(self,name):
        if not child_roles(name):
            return
        inputs=child_role_inputs(self.path,self.start)
        if not observation.is_o1(inputs):
            return
        self.check_records()
        require((self.phase=='MIXED')==(name=='mixed-native-s1.json'),'wrong O1 phase')
        require(self.phase in ('SIX','MIXED') and not os.path.lexists(self.path/name),'O1 request replay')
        if not hasattr(self,'o1_observer'):
            self.o1_observer=observation.LaunchObserver()
        self.o1_observer.begin(inputs,name,self.path,self.binding(),self.start['inputs_sha256'])

    def finish_child_observation(self,name):
        if child_roles(name) and hasattr(self,'o1_observer'):
            self.o1_observer.finish(name)

    def discard_child_observation(self):
        if hasattr(self,'o1_observer'):
            self.o1_observer.discard()

    def require_during_observation(self):
        inputs=child_role_inputs(self.path,self.start)
        if observation.is_o1(inputs):
            require(self.phase=='MIXED' and hasattr(self,'o1_observer'),'MIXED observation unavailable')
            self.o1_observer.during('mixed-native-s1.json')

    def record_o1_roles(self,name,raw,inputs,*,nonzero=False):
        receipt=read(self.path/name)
        require(receipt=={'binding':self.binding(),'raw':raw},'O1 raw receipt drift')
        self.reserve(0)
        window=self.o1_observer.take(name) if hasattr(self,'o1_observer') else None
        now=int(time.time())
        value=None
        try:
            value=observation.qualify(inputs,self.start,name,self.path,self.binding(),raw,window,now,
                                      **({'nonzero':True} if nonzero else {}))
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError):
            pass
        self.check_records()
        require(read(self.path/name)==receipt and child_role_inputs(self.path,self.start)==inputs,'O1 receipt/input drift')
        save(self.path/('child-role-'+name),{'binding':self.binding(),'raw':{
             'receipt':name,'receipt_sha256':digest(receipt),'inputs_sha256':self.start['inputs_sha256'],
             'recorded_epoch':now,'status':('AUTOMATIC_LAUNCH_MATCH_NONZERO' if nonzero else 'AUTOMATIC_OBSERVED_MATCH') if value is not None else 'UNKNOWN',
             'observation':value if value is not None else {'window':window}}})
        require(value is not None,'O1 role evidence not qualified: '+name)
        self.reserve(0)

    def record_child_roles(self,name,raw):
        nonzero=failed_child_receipt(name,raw)
        if not nonzero and not successful_child_receipt(name,raw):
            return
        inputs=child_role_inputs(self.path,self.start)
        if inputs is None:return
        if observation.is_o1(inputs):
            self.record_o1_roles(name,raw,inputs,nonzero=nonzero)
            return
        if nonzero:return  # historical manual profiles keep their old failure grade
        # Retained v2 acquisition is unreachable under the live O1 adapter;
        # legacy synthetic regression selects the old profile explicitly.
        expected=expected_child_roles(inputs,name)
        receipt=read(self.path/name)
        require(receipt=={'binding':self.binding(),'raw':raw},'child receipt drift')
        receipt_sha=digest(receipt)
        self.reserve(0)
        manual_observation=None
        try:
            if sys.stdin.isatty():
                # No expected path is offered as a prefilled "observation".
                # Only actual same-command evidence; UNKNOWN is an honest stop.
                text=input(f'Run {self.start["run_id"]} receipt={name} sha256={receipt_sha}. '
                           'Actual same-child evidence only: JSON method=same-child-observed, '
                           'child_pid (pytest process), observed_epoch, source (how this exact invocation '
                           'and related wrapper were observed), roles with actual path/resolved/version for '
                           +','.join(expected)+'. No secrets, no lookup/pin copy. UNKNOWN if not observed: ')
                if len(text)<=16384:
                    manual_observation=json.loads(text) if text!='UNKNOWN' else None
        except (ValueError,EOFError,KeyboardInterrupt):
            manual_observation=None
        now=int(time.time())
        valid=observed_child_shape(manual_observation,self.start,now,expected)
        status=('OPERATOR_OBSERVED_MATCH' if valid and manual_observation['roles']==expected
                else 'MISMATCH' if valid else 'UNKNOWN')
        self.check_records()
        require(digest(read(self.path/name))==receipt_sha
                and child_role_inputs(self.path,self.start)==inputs,'child input/receipt drift')
        save(self.path/('child-role-'+name),{'binding':self.binding(),'raw':{
             'receipt':name,'receipt_sha256':receipt_sha,'inputs_sha256':self.start['inputs_sha256'],
             'recorded_epoch':now,'status':status,'observation':manual_observation if valid else None}})
        require(status=='OPERATOR_OBSERVED_MATCH','child role evidence not qualified: '+name)
        self.reserve(0)

    def record_six(self, name, raw):
        self.check_records()
        require(self.phase == "SIX" and name in SIX_FILES, "wrong SIX record")
        require(type(raw) is dict, "wrong receipt type")
        save(self.path / name, {"binding": self.binding(), "raw": raw})
        self.record_child_roles(name,raw)

    def record_mixed(self, name, raw):
        self.check_records()
        require(self.phase == "MIXED" and name in MIXED_FILES | {"mixed-native-error.json","mixed-failure-effects.json"}, "wrong MIXED record")
        require(type(raw) is dict, "wrong receipt type")
        save(self.path / name, {"binding": self.binding(), "raw": raw})
        if failed_child_receipt(name,raw):
            # Also retain a returned nonzero in the exceptional finally path.
            # Qualification cannot interrupt original service cleanup.
            try:
                self.record_child_roles(name,raw)
            except BaseException:
                self.failed_child_observation_error=True

    def require_failed_child_observation(self,name):
        inputs=child_role_inputs(self.path,self.start)
        if observation.is_o1(inputs):
            self.reserve(0)
            require(not getattr(self,'failed_child_observation_error',False),'failed child observation unavailable')
            qualified_child_role_hash(self.path,self.start,inputs,name,nonzero=True)

    def receipt_hashes(self, names):
        self.check_records()
        hashes = {}
        for name in names:
            value = read(self.path / name)
            require(set(value) == {"binding", "raw"} and value["binding"] == self.binding()
                    and type(value["raw"]) is dict, "wrong-run raw receipt")
            hashes[name] = digest(value)
        return hashes

    def six_hashes(self):
        return self.receipt_hashes(SIX_FILES)

    def mixed_hashes(self):
        return self.receipt_hashes(MIXED_FILES)

    def advance(self, phase, evidence):
        self.reserve(0)
        require((self.phase, phase) in (("SETUP", "SIX"), ("SIX", "MIXED")), "phase order")
        require(type(evidence) is dict and evidence.get("binding") == self.binding(), "wrong-run evidence")
        if phase == "SIX":
            require(set(evidence) == {"binding", "setup_sha256"} and
                    is_digest(evidence["setup_sha256"]), "setup evidence missing")
        else:
            require(not os.path.lexists(self.path/"six-stop.json"),"SIX stop forbids MIXED entry")
            require(set(evidence) == {"binding", "six_hashes"} and
                    type(evidence["six_hashes"]) is dict and
                    set(evidence["six_hashes"]) == SIX_FILES and
                    all(is_digest(v) for v in evidence["six_hashes"].values()), "incomplete SIX receipts")
            require(evidence["six_hashes"] == self.six_hashes(), "SIX raw receipt mismatch")
            terminal = read(self.path / "client-terminal.json")["raw"]
            require(terminal.get("terminal") == "COMPLETED" and
                    type(terminal.get("observed_success_count")) is int and
                    terminal["observed_success_count"] == 18 and
                    terminal.get("listener_stopped") is True, "SIX terminal not eligible")
            first=read(self.path/"client-start.json")["raw"]
            if getattr(self,"stop_recovery_v11",False) or "stop_recovery_contract" in first:
                require(terminal.get("listener_completed") is True
                        and terminal.get("context_exit_ok") is True
                        and terminal.get("service_closed") is True,"SIX listener/context close not established")
            qualified_phase_role_hashes(self.path,self.start,"SIX")
            inputs=child_role_inputs(self.path,self.start)
            if inputs is not None and 'sdk_identity' in inputs:
                local=__import__('repeatable_dev_local')
                local.verify_sdk_phase_records(self.path,self.start,'SIX')
        save(self.path / (phase.lower() + "-entry.json"), evidence)
        self.phase = phase
        self.phase_begin = time.monotonic()
        self.reserve()

    def verify_prospective_sdk_seal(self,raw):
        pre=self.path/'preflight.json'
        if not os.path.lexists(pre) or 'sdk_identity' not in read(pre)['raw']['inputs']:
            return
        inputs=child_role_inputs(self.path,self.start)
        require(inputs is not None and 'sdk_identity' in inputs,'missing prospective SDK inputs')
        local=__import__('repeatable_dev_local')
        sdk=local.verify_sdk_phase_records(self.path,self.start,'SIX')
        if self.phase=='MIXED':
            sdk.update(local.verify_sdk_phase_records(self.path,self.start,'MIXED'))
        if raw.get('terminal')=='STOPPED_AT_SIX_CHECKPOINT':
            require(all(raw['original']['records'].get(n,{}).get('bytes',{}).get('sha256')==h
                        for n,h in sdk.items()),'missing SDK stop seal binding')
        else:
            require(all(raw['files'].get(n)==h for n,h in sdk.items()),'missing SDK seal binding')

    def seal_proof(self, value):
        self.reserve(0)
        require(type(value) is dict and value.get('binding')==self.binding()
                and value.get('raw',{}).get('phase')==self.phase,'wrong proof binding')
        # New prospective evidence must be part of the sealed original proof,
        # not an optional successful-looking sidecar. Historical validators
        # are selected by their authenticated old inputs.
        self.verify_prospective_sdk_seal(value['raw'])
        save(self.path/'run-proof.json',value)
        append_journal(self.path.parent.parent,self.domain,self.start['run_id'],'SEALED',digest(value),self.path_id)

    def finish(self, terminal, evidence_sha256):
        self.check_records()
        require(terminal in ("COMPLETED", "FAILED", "UNKNOWN", "STOPPED_AT_SIX_CHECKPOINT")
                and is_digest(evidence_sha256), "terminal evidence required")
        if terminal=="STOPPED_AT_SIX_CHECKPOINT":
            self.reserve()
            require(self.phase=="SIX" and getattr(self,'stop_recovery_v11',False),'wrong known stop phase/authority')
            proof=read(self.path/'run-proof.json');post=read(self.path/'post-effects.json')
            require(getattr(self,'_stop_seal_expected',None)==(digest(proof),digest(post['raw']),evidence_sha256)
                    and proof['raw']['terminal']==terminal and post['raw']['terminal']==terminal
                    and ledger_inventory(self.path.parent.parent)[self.start['run_id']]['SEALED']['record_sha256']==digest(proof),
                    'known stop requires the exact live double-sampled seal')
        if terminal == "COMPLETED":
            self.reserve(0)
            require(self.phase == "MIXED", "incomplete phases")
            require(evidence_sha256 == digest(self.mixed_hashes()), "MIXED raw receipt mismatch")
            terminal_record = read(self.path / "mixed-terminal.json")["raw"]
            require(terminal_record.get("terminal") == "COMPLETED" and
                    terminal_record.get("service_closed") is True and
                    terminal_record.get("overlap_witnessed") is True and
                    terminal_record.get("phases") == ["before", "during", "after"], "MIXED not eligible")
        if terminal in ("COMPLETED","FAILED"):
            inputs=child_role_inputs(self.path,self.start)
            if inputs is not None and 'sdk_identity' in inputs:
                local=__import__('repeatable_dev_local')
                local.verify_sdk_phase_records(self.path,self.start,'SIX')
                if self.phase=='MIXED':
                    local.verify_sdk_phase_records(self.path,self.start,'MIXED')
                require(os.path.lexists(self.path/'run-proof.json'),'prospective SDK seal required')
            qualified_phase_role_hashes(self.path,self.start,"SIX")
            if self.phase=="MIXED":qualified_phase_role_hashes(self.path,self.start,"MIXED")
        record = dict(self.binding(), terminal=terminal, phase=self.phase, evidence_sha256=evidence_sha256)
        post = self.path / "post-effects.json"
        if os.path.lexists(post):
            effects = read(post)
            require(set(effects) == {"binding", "raw"} and effects["binding"] == self.binding()
                    and type(effects["raw"]) is dict and effects["raw"].get("terminal") == terminal,
                    "wrong post-effects evidence")
            record["effects_sha256"] = digest(effects["raw"])
        proof=self.path/'run-proof.json'
        if os.path.lexists(proof):
            value=read(proof)
            require(value.get('binding')==self.binding() and value.get('raw',{}).get('terminal')==terminal
                    and value['raw'].get('phase')==self.phase and value['raw'].get('evidence_sha256')==evidence_sha256,'wrong run proof')
            if terminal in ('COMPLETED','FAILED','STOPPED_AT_SIX_CHECKPOINT'):
                self.verify_prospective_sdk_seal(value['raw'])
            record['proof_sha256']=digest(value)
        save(self.path / "terminal.json", record)
        append_journal(self.path.parent.parent,self.domain,self.start['run_id'],'TERMINAL',digest(record),self.path_id)
        self.closed = True


@contextmanager
def new_run(coordinator, session, run_id, reconciled, current_inputs_sha256,
            preflight_sha256, *, verify_current=None, preflight_value=None,
            verify_before_effects=None):
    """Record exclusive per-run state before any future foreign action.

    A qualified adapter must bind live host/input/consent/qualification and
    evidence, hold this context across preparation and both phases, and stop
    on every error. No external command execution is implemented here.
    """
    require(type(run_id) is str and ID.fullmatch(run_id), "invalid run ID")
    with coordinator_lock(coordinator, retain_fd=True) as (domain, lock_fd):
        now = int(time.time())
        session_sha = valid_session(session, coordinator, now)
        require(is_digest(preflight_sha256) and current_inputs_sha256 == session["inputs_sha256"],
                "current input/preflight mismatch")
        grant=check_one_use_preflight(session,preflight_value)
        if grant is not None:
            require(run_id==grant['run_id'] and verify_current is not None
                    and digest(preflight_value)==preflight_sha256,'wrong approved prospective run or preflight')
            refuse_consumed_one_use(coordinator,ledger_inventory(coordinator),session_sha,grant)
        h1=check_history(coordinator, reconciled)
        if h1 is not None:
            require(verify_current is not None and type(preflight_value) is dict
                    and digest(preflight_value)==preflight_sha256
                    and preflight_value.get('reconciled')==reconciled
                    and preflight_value.get('prior_outputs')==h1['outputs']
                    and preflight_value.get('inputs_sha256')==current_inputs_sha256,
                    'H1 requires bound full preflight, not a caller-supplied history map')
        # Repeat read-only live validation while holding the physical lock,
        # before creating the run ID or writing any record. A failed diagnostic
        # must not leave a consumed/unknown run. The adapter must not mutate
        # resources here or launch any foreign code.
        if verify_current is not None:
            require(verify_current() == preflight_sha256, "preflight changed under lock")
            now = int(time.time())
            require(valid_session(session, coordinator, now) == session_sha,
                    "session drift during preflight")
            require(check_history(coordinator, reconciled)==h1,'history changed under lock')
        entries=ledger_inventory(coordinator)
        require(check_one_use_preflight(session,preflight_value)==grant,'prospective preflight drift before START')
        if grant is not None:
            require(valid_session(session,coordinator,int(time.time()))==session_sha
                    and run_id==grant['run_id'] and digest(preflight_value)==preflight_sha256,
                    'prospective session drift before START')
            refuse_consumed_one_use(coordinator,entries,session_sha,grant)
        require(run_id not in entries,'duplicate run ID')
        path = coordinator / "runs" / run_id
        path.mkdir(mode=0o700)
        fsync_dir(path.parent)
        start = {"run_id": run_id, "session_sha256": session_sha, "started_epoch": now,
                 "expires_epoch": min(now + 4800, session["expires_epoch"]),
                 "inputs_sha256": current_inputs_sha256, "preflight_sha256": preflight_sha256,
                 "prior_effects_sha256": digest(reconciled)}
        if grant is not None:
            start['one_use']=dict(grant)
        save(path / "start.json", start)
        run = Run(path, start, domain)
        run.lock_fd = lock_fd  # inherited only by the exact bound phase worker
        run.h1_prior_sample = h1['sample'] if h1 is not None else None
        if preflight_value is not None:
            require(digest(preflight_value)==preflight_sha256,'preflight bytes drift')
            save(path/'preflight.json',{'binding':run.binding(),'raw':preflight_value})
        append_journal(coordinator,domain,run_id,'START',digest(start),run.path_id)
        if h1 is not None:
            # Only this live run's START can be excluded from the historical
            # scan. Its saved preflight and every predecessor are rechecked
            # under this same coordinator before writing EFFECTS.
            def check_before_effects():
                require(verify_before_effects is not None,'H1 current input verifier required before effects')
                require(valid_session(session,coordinator,int(time.time()))==session_sha,
                        'H1 session drift before effects')
                verify_before_effects()
                local=sys.modules.get('repeatable_dev_local')
                require(local is not None and local.h1_checked_history(coordinator,reconciled,active=run)==h1,
                        'H1 prior proof/identity drift before effects')
                require(valid_session(session,coordinator,int(time.time()))==session_sha,
                        'H1 session drift during pre-effect check')
            run.h1_pre_effect_check=check_before_effects
        try:
            yield run
        finally:
            # A missing terminal is deliberately unresolved; never rearm it.
            run.closed = True
