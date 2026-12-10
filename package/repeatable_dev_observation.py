"""O1 test-only evidence acquisition; no launch, grant or product mutation."""
import json
from pathlib import Path
import re
import sys
import threading
import time

DESIGN = '3007790d147e0550bb1b8e93e2ddd9a9d4c585c3'
PROFILE = 'operator-trusted-installed-o1'
PREFIX = 'RC119_O1_OBSERVATION='
GRADES = ('PIPENV_WRAPPER_LAUNCH_OBSERVED',
          'PIPENV_SHEBANG_INTERPRETER_BOUND_NOT_RUNTIME_OBSERVED',
          'PIPENV_ENTRY_PINNED_TRUSTED_NOT_LOADED_OBSERVED')


def need(ok, message):
    if not ok:
        raise ValueError(message)


def is_o1(inputs):
    p = inputs.get('trusted_toolchain') if type(inputs) is dict else None
    return type(p) is dict and p.get('kind') == PROFILE and p.get('design') == DESIGN


def expected_launch(inputs, name, run_path):
    need(is_o1(inputs), 'wrong O1 profile')
    mixed = name == 'mixed-native-s1.json'
    match = re.fullmatch(r'(Direct|REST|MCP)-(S1|S3)\.json', name)
    need(mixed or match is not None, 'wrong O1 receipt')
    s3 = not mixed and match[2] == 'S3'
    root = run_path/'mixed/workspace' if mixed else Path(inputs['prepared_root'])/'workspace'
    project = 'py-pipenv' if s3 else 'py-direct'
    pins = inputs['pins']
    exe = pins['pipenv']['resolved'] if s3 else pins['service_python']['path']
    argv = [exe, 'run', 'python', '-m', 'pytest', '-q'] if s3 else [exe, '-m', 'pytest', '-q']
    return {'executable':exe, 'argv':argv, 'cwd':str(root/project)}, root, s3


class LaunchObserver:
    """Passive process-wide hook, single bounded request, no env retention.

    A Popen audit event precedes spawn. It does not establish PID or success.
    Do not raise into the product launcher or cleanup on observer failure.
    """
    def __init__(self):
        self.lock = threading.RLock()
        self.active = self.last = self.expected = self.git = None
        self.bad = self.registered = False
        self.marker = object()
        sys.addaudithook(self.audit)
        sys.audit('rc119.o1.registration', self.marker)
        need(self.registered, 'O1 registration unavailable')

    def audit(self, kind, args):
        try:
            if kind == 'rc119.o1.registration':
                if len(args) == 1 and args[0] is self.marker:
                    self.registered = True
                return
            if kind != 'subprocess.Popen':
                return
            with self.lock:
                if self.active is None:
                    return
                if len(args) != 4:
                    self.active['invalid'] = True
                    return
                exe, argv, cwd, _ = args
                # Only the existing separate-cwd product Git is unrelated.
                if (self.git is not None and type(exe) is str and exe in self.git[0]
                        and cwd == self.git[1] and type(argv) in (tuple,list)
                        and argv and argv[0] == exe):
                    return
                if (type(exe) is not str or type(cwd) is not str
                        or type(argv) not in (tuple,list) or len(argv) > 8
                        or any(type(x) is not str for x in argv)
                        or exe != self.expected['executable'] or list(argv) != self.expected['argv']
                        or cwd != self.expected['cwd'] or self.active['event'] is not None):
                    self.active['invalid'] = True
                    return
                self.active['event'] = dict(executable=exe,argv=list(argv),cwd=cwd,observed_ns=time.time_ns())
        except BaseException:
            self.bad = True

    def begin(self, inputs, name, run_path, binding, inputs_sha256):
        expected, root, _ = expected_launch(inputs, name, run_path)
        with self.lock:
            need(self.registered and not self.bad and self.active is None and self.last is None,
                 'O1 request already active or unavailable')
            self.expected = expected
            self.git = None
            if name == 'mixed-native-s1.json':
                git = inputs['pins']['product_git']
                self.git = ((git['path'],git['resolved']),str(root))
            self.active = dict(receipt=name,binding=dict(binding),inputs_sha256=inputs_sha256,
                               opened_ns=time.time_ns(),closed_ns=None,event=None,invalid=False)

    def finish(self, name):
        # Observation failure cannot hide an already returned product receipt.
        # The caller saves the result and the absent/invalid window is UNKNOWN.
        try:
            with self.lock:
                if self.active is None:
                    return
                row = self.active
                row['closed_ns'] = time.time_ns()
                row['invalid'] = bool(row['invalid'] or self.bad or row['receipt'] != name)
                self.active = self.expected = self.git = None
                self.last = row
        except BaseException:
            self.bad = True

    def during(self, name):
        with self.lock:
            row = self.active if self.active is not None else self.last
            need(not self.bad and row is not None and row['receipt'] == name
                 and row['invalid'] is False and row['event'] is not None,
                 'MIXED during launch observation missing or ambiguous')

    def take(self, name):
        with self.lock:
            row = self.last
            self.last = None
            return row if not self.bad and row is not None and row['receipt'] == name else None

    def discard(self):
        with self.lock:
            self.active = self.last = self.expected = self.git = None


def parse_child(stdout, stderr, count):
    need(type(stdout) is str and type(stderr) is str and len(stdout)<=48000 and len(stderr)<=48000,
         'unavailable product output')
    lines = [x.strip() for x in stdout.splitlines() if x.strip()]
    need(bool(lines) and re.fullmatch(rf'{count} passed in [0-9]+(?:\.[0-9]+)?s',lines[-1]) is not None,
         'original pytest summary missing')
    summary = re.compile(r'^(?:=+\s*)?\d+\s+(?:passed|failed|skipped|deselected|xfailed|xpassed|errors?|warnings?)\b')
    need(sum(bool(summary.match(x.strip())) for x in (stdout+'\n'+stderr).splitlines())==1,
         'ambiguous summary')
    records = [x[len(PREFIX):] for x in lines[:-1] if x.startswith(PREFIX)]
    need(len(records)==1 and (stdout+'\n'+stderr).count(PREFIX)==1 and len(records[0])<=8192,
         'missing duplicate or oversized O1 record')
    v = json.loads(records[0])
    need(json.dumps(v,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False)==records[0],
         'noncanonical O1 record')
    keys = {'pid','observed_ns','executable','resolved','prefix','base_prefix','version','cache_tag',
            'pytest_path','pytest_resolved','pytest_version'}
    need(type(v) is dict and set(v)==keys and type(v['pid']) is int and v['pid']>0
         and type(v['observed_ns']) is int,'invalid O1 record shape')
    for k in keys-{'pid','observed_ns'}:
        need(type(v[k]) is str and 0<len(v[k])<=2000 and not any(ord(ch)<32 for ch in v[k]),'invalid O1 text')
    for k in ('executable','resolved','prefix','base_prefix','pytest_path','pytest_resolved'):
        need(Path(v[k]).is_absolute(),'nonabsolute O1 path')
    return v


def qualify(inputs, start, name, run_path, binding, raw, window, recorded_epoch, *, nonzero=False):
    """Bind an actual launch to the original success or ordinary nonzero receipt.

    Nonzero proves only the launch and original result, never a successful
    terminal hook or the final Python/pytest role observation.
    """
    expected, _, s3 = expected_launch(inputs,name,run_path)
    mixed = name == 'mixed-native-s1.json'
    need(type(window) is dict and set(window)=={'receipt','binding','inputs_sha256','opened_ns','closed_ns','event','invalid'}
         and window['receipt']==name and window['binding']==binding and window['inputs_sha256']==start['inputs_sha256']
         and window['invalid'] is False,'unbound O1 launch window')
    event = window['event']
    need(type(event) is dict and set(event)==set(expected)|{'observed_ns'}
         and all(event[k]==v for k,v in expected.items()),'wrong O1 event')
    need(all(type(n) is int for n in (window['opened_ns'],window['closed_ns'],event['observed_ns'],recorded_epoch))
         and start['started_epoch']*10**9<=window['opened_ns']<=event['observed_ns']<=window['closed_ns']<(recorded_epoch+1)*10**9
         and recorded_epoch<=start['expires_epoch'],'O1 launch window outside approved time')
    project = 'py-pipenv' if s3 else 'py-direct'
    logical = ['python','-m','pytest','-q']
    need(raw.get('request')=={'workspace':'a','cwd':project,'argv':logical,'timeout_seconds':120,'dry_run':False},'O1 request mismatch')
    if not mixed:
        route,case = name[:-5].split('-')
        need(raw.get('route')==route and raw.get('case')==case and raw.get('observed_success') is (not nonzero),'O1 route or oracle mismatch')
    result = raw['result']
    need(type(result) is dict and type(result.get('exit_code')) is int
         and (result['exit_code'] > 0 if nonzero else result['exit_code'] == 0),
         'original O1 exit class mismatch')
    oracle = dict(workspace='a',cwd=project,requested_argv=logical,
                  effective_argv=['pipenv','run',*logical] if s3 else logical,
                  runner='pipenv' if s3 else 'direct',runner_project=project,
                  planned_go_output=None,planned_script_sha256=None,
                  planned_pipfile_sha256='53d08599df3dab5601f447063287459b09e4807b368dbe20d58997329f826957' if s3 else None,
                  status='exited',executed=True,exit_code=result['exit_code'],timed_out=False,process_may_be_running=True,
                  cleanup_proven=False,full_descendant_tree_clean='not_proven',dry_run=False,mode='local_best_effort',
                  output_complete=True,pipe_reader_failed=False,pipe_reader_finished=True,
                  stdout_truncated=False,stderr_truncated=False,output_limit_chars=48000,content_trust='untrusted_command_output')
    need(type(result) is dict and all(k in result and type(result[k]) is type(v) and result[k]==v for k,v in oracle.items()),
         'original O1 product oracle failed')
    if nonzero:
        need(all(type(result.get(k)) is str and len(result[k])<=48000 for k in ('stdout','stderr')),
             'unavailable original nonzero output')
        # The pinned overlay emits its observation only on success. Do not
        # require a success summary, or accept contradictory success evidence.
        need(PREFIX not in result['stdout'] and PREFIX not in result['stderr'],
             'success-only O1 observation contradicts nonzero exit')
        return {'window':window,'child':None,'pipenv_evidence':list(GRADES) if s3 else []}
    child = parse_child(result['stdout'],result['stderr'],3 if mixed else 2)
    need(event['observed_ns']<=child['observed_ns']<=window['closed_ns'],'stale O1 child record')
    pins = inputs['pins']; runtime = inputs['runtime']
    py = 's3_python' if s3 else 'service_python'; pt = 's3_pytest' if s3 else 'service_pytest'
    need(child['executable']==pins[py]['path'] and child['resolved']==pins[py]['resolved']
         and child['prefix']==str(Path(pins[py]['path']).parent.parent) and child['prefix']!=child['base_prefix']
         and child['version'].split()[0]==inputs['trusted_toolchain']['installations'][py]['version']
         and child['cache_tag']==runtime[1 if s3 else 0] and child['pytest_path']==pins[pt]['path']
         and child['pytest_resolved']==pins[pt]['resolved'] and child['pytest_version']==runtime[3 if s3 else 2],
         'actual O1 child role mismatch')
    return {'window':window,'child':child,'pipenv_evidence':list(GRADES) if s3 else []}
