"""T0: actual exact SIX/MIXED client bodies, fake product/transport and fixtures.
No product imports, real TCP, native subprocess, Git process or Mac execution.
"""
from contextlib import asynccontextmanager
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import types
import unittest
from unittest.mock import patch

import repeatable_dev_control as c
import repeatable_dev_fixtures as f
import test_repeatable_dev_workflow as prior
from clients import observe_dev003_six_rev15 as six
from clients import observe_dev003_mixed_rev15 as mixed

NS = types.SimpleNamespace


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def inline(coro):
    # All fake SDK operations are immediate coroutines; no event loop/socket.
    try:
        coro.send(None)
    except StopIteration as stop:
        return stop.value
    raise AssertionError('unexpected coroutine suspension')


class ActualClients(unittest.TestCase):
    def setUp(self):
        self.b = b = prior.WorkflowTests('test_repeat_success_with_fresh_layout_and_preserved_output')
        b.setUp()
        self.addCleanup(b.doCleanups)
        (b.prepared / 'source').mkdir(mode=0o700)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(b.prepared / 'source')
        old_umask = os.umask(0o077)
        self.addCleanup(os.umask, old_umask)
        # Replace the test-only placeholder with the exact real client bytes.
        b.six_path.unlink()
        raw = Path(six.__file__).read_bytes()
        self.assertEqual(sha(raw), mixed.SIX_SHA256)
        f.write_new(b.six_path, raw)
        b.six = vars(six)
        b.mixed = vars(mixed)
        self.calls = []
        self.services = []
        self.failure = None
        self.overlap = True
        self.stop_at = None
        self.bad_status = False
        self.close_failure = False
        self.lifespan_fault = None
        self.early_mixed_failure = False
        self.mixed_close_failure = False
        self.fake_modules = {}
        self._install_fakes()
        self._patch(six, 'operator_admission', self.admit)
        self._patch(six, 'asyncio', NS(run=inline))
        self._patch(six, 'socket', NS(socket=self.fake_socket, AF_INET=2, SOCK_STREAM=1))
        self._patch(six, 'threading', NS(Thread=self.fake_listener_thread))
        # Avoid contaminating the actual interpreter's sys.path across cases.
        self._patch(sys, 'path', list(sys.path))

    def _patch(self, obj, name, value):
        p = patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def admit(self, route, case):
        if self.stop_at == (route, case[0]):
            raise RuntimeError('operator stop')
        self.calls.append(('admit', route, case[0]))

    def fake_socket(self, *args):
        class Sock:
            def bind(_, addr):
                assert addr == ('127.0.0.1', 18765)
            def listen(_, backlog):
                assert backlog == 32
            def setblocking(_, value):
                assert value is False
            def close(_):
                pass
        return Sock()

    def fake_listener_thread(self, target, kwargs, daemon):
        self.assertFalse(daemon)
        if 'server' in kwargs:
            # V1.1 requires a real thread-to-parent completion witness.
            # Run only the inert Server below; no sockets, SDK or native.
            import threading
            return threading.Thread(target=target,kwargs=kwargs,daemon=daemon)
        server = target.__self__
        return NS(start=lambda: setattr(server, 'started', True),
                  is_alive=lambda: server.started and not server.should_exit,
                  join=lambda timeout: setattr(server, 'started', False))

    def _install_fakes(self):
        t = self
        class Service:
            def __init__(self, config, config_dir):
                self.root = Path(config['workspaces']['a']['root'])
                self.config_dir = config_dir
                self.mixed = config['server'].get('git', {}).get('enabled', False)
                self.active = 0
                self.backup_count = 0
                self.closed = False
                self._lbe_owner = NS(snapshot=lambda: dict(unavailable=False, closing=False,
                    running_direct_children=self.active, reserved_slots=self.active))
                t.services.append(self)
                assert config['schema_version'] == 2
                assert config_dir == t.b.coord / 'runs' / config_dir.relative_to(t.b.coord / 'runs').parts[0] / ('mixed/private' if self.mixed else 'private')
            def info(self):
                return {'exec_policy': {'mvp_readiness': {'six_command_apply': 'eligible'}}}
            def invoke_exec(self, workspace, cwd, argv, timeout_seconds, dry_run):
                assert workspace == 'a' and timeout_seconds == 120 and dry_run is False
                case = next(case for case in six.CASES if case[1] == cwd and list(case[2]) == argv)
                t.calls.append(('exec', 'MIXED' if self.mixed else t.route, case[0]))
                if hasattr(t,'o1_launch'):
                    t.o1_launch(self,case)
                result = t.b.result(case)
                result['planned_pipfile_sha256'] = six.S3_PIPFILE_SHA256 if case[0] == 'S3' else None
                if case[0] == 'S6':
                    (self.root / 'go-project/bin/app').write_bytes(b'synthetic build artifact')
                if self.mixed and t.early_mixed_failure:
                    result.update(exit_code=1,stdout="1 failed in 0.1s")
                    return result
                if self.mixed:
                    self.active = 1
                    try:
                        (self.root / mixed.STARTED).write_bytes(b'STARTED\n')
                        until = time.monotonic() + 2
                        while (self.root / mixed.SAFE).read_bytes() != b'DURING\n':
                            if time.monotonic() > until:
                                raise RuntimeError('synthetic overlap timeout')
                            time.sleep(0.005)
                        if t.overlap:
                            (self.root / mixed.SAW).write_bytes(b'SAW_DURING\n')
                        result['stdout'] = '3 passed in 0.1s'
                    finally:
                        self.active = 0
                if t.failure and t.failure[:2] == ('MIXED' if self.mixed else t.route, case[0]):
                    result.update(t.failure[2])
                if hasattr(t,'o1_result'):
                    t.o1_result(self,case,result)
                return result
            def invoke_git(self, workspace, command, cwd, timeout_seconds, dry_run):
                assert self.mixed and workspace == 'a' and command == 'status' and cwd == '.' and timeout_seconds == 10 and dry_run is False
                t.calls.append(('git', self.active))
                if hasattr(t,'o1_git'):
                    t.o1_git(self)
                return dict(workspace='a', command='status', cwd='.', dry_run=False, execute_started=True,
                            repository_checked=True, remote_checked=False, exit_code=0, timed_out=False,
                            output_truncated=False, cleanup_status='complete')
            def invoke(self, workspace, command, path, *args, **kwargs):
                assert self.mixed and workspace == 'a' and path == mixed.SAFE
                target = self.root / path
                old = target.read_bytes()
                if command == 'read_file':
                    return dict(workspace='a', path=path, file_sha256=sha(old), truncated=False)
                assert command == 'write_file' and args[1] == sha(old) and kwargs == {'dry_run': False}
                new = args[0].encode()
                # Model the actual fixed product writer's bounded private backup
                # side effect, not only its target write. No product invocation.
                directory = self.root / '.gateway-backups'
                directory.mkdir(mode=0o700, exist_ok=True)
                if self.backup_count == 0:
                    f.write_new(directory / '.lock', b'')
                self.backup_count += 1
                name = f'20261210T130000Z-{self.backup_count:032x}.bak'
                payload = directory / name
                metadata = payload.with_suffix('.json')
                f.write_new(payload, old)
                f.write_new(metadata, json.dumps(dict(path=path, sha256=sha(old),
                                                       bytes=len(old), backup=name),
                                                  ensure_ascii=True).encode())
                target.write_bytes(new)
                result = dict(workspace='a', path=path, operation='write', dry_run=False,
                              applied=True, changed=True, old_sha256=sha(old),
                              new_sha256=sha(new), size_bytes=len(new),
                              backup_path='.gateway-backups/' + name)
                if hasattr(t, 'backup_effect'):
                    t.backup_effect(self, result, payload, metadata)
                return result
            def close(self):
                if t.close_failure or (self.mixed and t.mixed_close_failure):
                    raise RuntimeError('synthetic close failure')
                self.closed = True
        def direct_wrapper(service):
            # Each route explicitly identifies its fake transport before using the same service.
            original = service.invoke_exec
            def direct(*args, **kwargs):
                if not getattr(t, 'route', None):
                    t.route = 'Direct'
                try:
                    return original(*args, **kwargs)
                finally:
                    t.route = None
            service.invoke_exec = direct
            return service
        def factory(config, config_dir):
            return direct_wrapper(Service(config, config_dir))
        class Pause:
            # Deliberate inert coroutine suspension, not an event loop/socket.
            def __await__(self):
                yield None

        class Event:
            def __init__(self):
                self.value=False
            def set(self):
                self.value=True
            def is_set(self):
                return self.value

        async def app(scope, receive, send):
            assert scope['type']=='lifespan'
            assert (await receive())['type']=='lifespan.startup'
            if t.lifespan_fault=='startup_failed':
                await send({'type':'lifespan.startup.failed','message':'SENSITIVE inert startup'})
                return
            await send({'type':'lifespan.startup.complete'})
            assert (await receive())['type']=='lifespan.shutdown'
            if t.lifespan_fault=='missing_shutdown_ack':
                return
            if t.lifespan_fault=='shutdown_failed':
                await send({'type':'lifespan.shutdown.failed','message':'SENSITIVE inert shutdown'})
                return
            await send({'type':'lifespan.shutdown.complete'})
            if t.lifespan_fault=='error_occurred':
                raise RuntimeError('SENSITIVE inert lifespan internal error')
            if t.lifespan_fault=='missing_return':
                await Pause()

        class Server:
            def __init__(self, config):
                self.config=config
                self.started=False
                self.should_exit=False
                self.force_exit=False
                self.coro=None
                self.lifespan=NS(startup_event=Event(),shutdown_event=Event(),
                    startup_failed=False,shutdown_failed=False,error_occurred=False,should_exit=False)

            def step_lifespan(self):
                if self.coro is None:
                    return
                try:
                    self.coro.send(None)
                except StopIteration:
                    self.coro=None
                    self.lifespan.startup_event.set()
                    self.lifespan.shutdown_event.set()
                except BaseException:
                    # Model the supported LifespanOn.main internal catch;
                    # never print inert exception text, and return normally.
                    self.coro=None
                    self.lifespan.error_occurred=True
                    self.lifespan.startup_event.set()
                    self.lifespan.shutdown_event.set()

            def start_lifespan(self):
                life=self.lifespan
                async def receive():
                    if not life.startup_event.is_set():
                        return {'type':'lifespan.startup'}
                    await Pause()
                    return {'type':'lifespan.shutdown'}
                async def send(message):
                    kind=message['type']
                    if kind.startswith('lifespan.startup.'):
                        life.startup_failed=kind.endswith('.failed')
                        life.startup_event.set()
                    else:
                        life.shutdown_failed=kind.endswith('.failed')
                        life.shutdown_event.set()
                self.coro=self.config.app({'type':'lifespan'},receive,send)
                self.step_lifespan()
                life.should_exit=life.startup_failed or life.error_occurred

            def abort_lifespan(self):
                if self.coro is not None:
                    self.coro.close()
                    self.coro=None

            def finish_lifespan(self):
                self.step_lifespan()
                # Mimic final event setting even on an incomplete protocol.
                self.abort_lifespan()
                self.lifespan.shutdown_event.set()
                self.lifespan.should_exit=(self.lifespan.startup_failed or
                    self.lifespan.shutdown_failed or self.lifespan.error_occurred)
                if t.lifespan_fault=='unavailable':
                    del self.lifespan
                if t.lifespan_fault=='forced':
                    self.force_exit=True

            def run(self, **kwargs):
                # Actual Thread only; all ASGI state is an inert protocol seam.
                try:
                    self.start_lifespan()
                    self.started=True
                    while not self.should_exit:
                        time.sleep(0.001)
                    self.finish_lifespan()
                finally:
                    self.abort_lifespan()
        class HTTP:
            def __init__(self, **kw):
                assert kw['base_url'] == 'http://127.0.0.1:18765' and kw['trust_env'] is False and kw['follow_redirects'] is False
            async def __aenter__(self):
                return self
            async def __aexit__(self, *args):
                pass
            async def get(self, path):
                assert path == '/info'
                return NS(status_code=200, json=lambda: t.services[-1].info())
            async def post(self, path, json):
                assert path == '/run'
                t.route = 'REST'
                value = t.services[-1].invoke_exec(json['workspace'], json['cwd'], json['argv'], json['timeout_seconds'], json['dry_run'])
                return NS(status_code=200, json=lambda: value)
        class Session:
            def __init__(self, *args):
                pass
            async def __aenter__(self):
                return self
            async def __aexit__(self, *args):
                pass
            async def initialize(self):
                pass
            async def list_tools(self):
                return NS(tools=[NS(name=n) for n in ('run_command', 'gateway_info', 'list_workspaces')])
            async def call_tool(self, tool, args):
                if tool == 'gateway_info':
                    return NS(is_error=False, structured_content={} if t.bad_status else t.services[-1].info())
                assert tool == 'run_command'
                t.route = 'MCP'
                value = t.services[-1].invoke_exec(args['workspace'], args['cwd'], args['argv'], args['timeout_seconds'], args['dry_run'])
                return NS(is_error=False, structured_content=value)
        @asynccontextmanager
        async def stream(url, http_client):
            assert url == 'http://127.0.0.1:18765/mcp'
            yield None, None
        fake = {'gateway': NS(), 'gateway.http_multi': NS(create_multi_app=lambda *a, **k: app),
                'gateway.workspaces': NS(WorkspaceService=factory),
                'gateway.workspaces_config': NS(parse_workspace_config=lambda cfg: cfg),
                'httpx2': NS(AsyncClient=HTTP, Timeout=lambda *a, **k: None),
                'uvicorn': NS(Server=Server, Config=lambda app, **kw: NS(app=app, **kw)),
                'mcp': NS(), 'mcp.client': NS(), 'mcp.client.session': NS(ClientSession=Session),
                'mcp.client.streamable_http': NS(streamable_http_client=stream)}
        p = patch.dict(sys.modules, fake)
        p.start()
        self.addCleanup(p.stop)

    def run_path(self, rid='r1'):
        return self.b.coord / 'runs' / rid

    def test_exact_full_client_flow_and_second_run(self):
        self.assertEqual(self.b.execute(), 'COMPLETED')
        expected = [('exec', route, case[0]) for case in six.CASES for route in ('Direct','REST','MCP')]
        self.assertEqual([x for x in self.calls if x[0]=='exec'], expected + [('exec','MIXED','S1')])
        self.assertEqual([x for x in self.calls if x[0]=='git'], [('git',0),('git',1),('git',0)])
        self.assertTrue(all(s.closed for s in self.services))
        self.assertEqual((self.run_path()/'mixed/workspace'/mixed.SAFE).read_bytes(), b'AFTER\n')
        first = c.read(self.run_path()/'mixed-start.json')['raw']['six_receipt_hashes']
        self.assertEqual(len(first),20)
        self.b.reconcile('r1')
        self.b.live['prior_outputs'] = f.inspect_workspace(self.b.prepared/'workspace',self.b.venv_sha,self.b.runtime)
        self.assertEqual(self.b.execute('r2'),'COMPLETED')
        self.assertEqual((self.run_path('r2')/'prior-generated/go-project/bin/app').read_bytes(),b'synthetic build artifact')
        self.assertNotEqual(first,c.read(self.run_path('r2')/'mixed-start.json')['raw']['six_receipt_hashes'])

    def test_s1_false_success_stops(self):
        self.failure=('REST','S1',{'stdout':'1 skipped in 0.1s'})
        self.assertEqual(self.b.execute(),'UNKNOWN')
        self.assertEqual([x for x in self.calls if x[0]=='exec'],[('exec','Direct','S1'),('exec','REST','S1')])
        raw=c.read(self.run_path()/'REST-S1.json')['raw']
        self.assertEqual(raw['result']['exit_code'],0)
        self.assertFalse(raw['observed_success'])
        self.assertFalse((self.run_path()/'mixed-start.json').exists())

    def test_s3_wrong_witness_stops(self):
        self.failure=('MCP','S3',{'stdout':'3 passed in 0.1s'})
        self.assertEqual(self.b.execute(),'UNKNOWN')
        self.assertFalse((self.run_path()/'Direct-S4.json').exists())

    def test_known_nonzero_stops_and_distinct_run_works(self):
        self.failure=('MCP','S1',{'exit_code':1,'stdout':'1 failed in 0.1s'})
        self.assertEqual(self.b.execute(),'FAILED')
        self.b.reconcile('r1')
        self.failure=None
        self.assertEqual(self.b.execute('r2'),'COMPLETED')

    def test_missing_mixed_overlap_never_completes(self):
        self.overlap=False
        self.assertEqual(self.b.execute(),'UNKNOWN')
        self.assertFalse((self.run_path()/'mixed-after-git.json').exists())

    def test_mixed_wrong_pytest_count_stops(self):
        self.failure=('MIXED','S1',{'stdout':'2 passed in 0.1s'})
        self.assertEqual(self.b.execute(),'UNKNOWN')
        self.assertFalse((self.run_path()/'mixed-after-git.json').exists())

    def test_operator_stop_no_next_admission(self):
        self.stop_at=('REST','S1')
        self.assertEqual(self.b.execute(),'UNKNOWN')
        self.assertEqual([x for x in self.calls if x[0]=='exec'],[('exec','Direct','S1')])

    def test_status_mismatch_before_first_exec(self):
        self.bad_status=True
        self.assertEqual(self.b.execute(),'UNKNOWN')
        self.assertFalse(any(x[0]=='exec' for x in self.calls))

    def test_close_failure_preserves_unresolved_run(self):
        self.close_failure=True
        with self.assertRaisesRegex(RuntimeError,'close failure'):
            self.b.execute()
        self.assertFalse((self.run_path()/'terminal.json').exists())
        self.assertFalse((self.run_path()/'mixed-start.json').exists())

    def test_copied_six_receipt_is_denied(self):
        self.assertEqual(self.b.execute(),'COMPLETED')
        self.b.reconcile('r1')
        self.b.live['prior_outputs']=f.inspect_workspace(self.b.prepared/'workspace',self.b.venv_sha,self.b.runtime)
        original=mixed.six_receipts
        def copy_one(control, six_ns, six_path):
            path=control.path/'REST-S1.json'
            # Synthetic corruption of a newly generated receipt, not actual history.
            path.write_bytes((self.run_path()/'REST-S1.json').read_bytes())
            return original(control,six_ns,six_path)
        self._patch(mixed,'six_receipts',copy_one)
        with self.assertRaisesRegex(RuntimeError,'Wrong-run receipt'):
            self.b.execute('r2')
        self.assertFalse((self.run_path('r2')/'mixed-start.json').exists())

if __name__=='__main__':
    unittest.main(verbosity=2)
