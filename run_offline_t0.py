"""Exact external source package T0 only. No product imports or live operation."""
from pathlib import Path
import hashlib
import os
import platform
import sys
import unittest

ROOT = Path(__file__).resolve().parent
LEGACY = ('test_repeatable_actual_clients', 'test_repeatable_dev_workflow', 'test_repeatable_local',
          'test_repeatable_phase_history', 'test_rev15_active_gate', 'test_rev15_fix_inputs',
          'test_rev15_history_counterexamples')
NEW = ('test_fix004_binding', 'test_rev17_permissions', 'test_rev17_fix_findings', 'test_rev18_trusted_toolchain', 'test_rev18_fix001')


def verify_index():
    raw = (ROOT/'INDEX.sha256-git').read_bytes()
    seen = set()
    for line in raw.decode('utf-8').splitlines():
        sha, blob, length, rel = line.split(' ', 3)
        p = ROOT/rel
        if rel in seen or not p.is_relative_to(ROOT) or p.resolve(strict=True) != p or not p.is_file():
            raise AssertionError('invalid indexed path: '+rel)
        seen.add(rel)
        data = p.read_bytes()
        git = hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
        if len(data) != int(length) or hashlib.sha256(data).hexdigest() != sha or git != blob:
            raise AssertionError('index mismatch: '+rel)
    manifest = (ROOT/'package/PACKAGE.sha256').read_bytes()
    expected = set()
    for line in manifest.decode('ascii').splitlines():
        digest, rel = line.split('  ', 1)
        p = ROOT/'package'/rel
        if hashlib.sha256(p.read_bytes()).hexdigest() != digest:
            raise AssertionError('package mismatch: '+rel)
        expected.add(rel)
    actual = {str(p.relative_to(ROOT/'package')) for p in (ROOT/'package').rglob('*') if p.is_file()}
    if actual != expected | {'PACKAGE.sha256'} or len(expected) != 8:
        raise AssertionError('runtime package set mismatch')
    actual_tests = {str(p.relative_to(ROOT)) for p in (ROOT/'tests').rglob('*') if p.is_file()}
    if actual_tests != {p for p in seen if p.startswith('tests/')}:
        raise AssertionError('test file set mismatch')
    overlays={'overlays/py-direct/conftest.py','overlays/py-pipenv/conftest.py'}
    actual_overlays={str(p.relative_to(ROOT)) for p in (ROOT/'overlays').rglob('*') if p.is_file()}
    if actual_overlays!=overlays or not overlays<=seen or len({(ROOT/p).read_bytes() for p in overlays})!=1:
        raise AssertionError('O1 overlay identity drift')
    print('INDEX_SHA256='+hashlib.sha256(raw).hexdigest(), flush=True)
    print('INDEX_CONTENT_PASS='+str(len(seen)), flush=True)
    print('PACKAGE_MANIFEST_SHA256='+hashlib.sha256(manifest).hexdigest(), flush=True)
    print('RUNTIME_SOURCE_PASS=8/8', flush=True)


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ('legacy','new','o1','h1','stop-v11','sdk-v11'):
        raise SystemExit('select legacy or new T0 suite')
    if sys.platform != 'linux' or os.getuid() != os.geteuid() or os.geteuid() == 0 or not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise SystemExit('nonroot isolated Linux Python -I -S -B required')
    verify_index()
    print('T0_SCOPE=FULL_MODULE_PACKAGE_OFFLINE_SYNTHETIC',flush=True)
    print('PYTHON='+platform.python_version()+' UID='+str(os.geteuid()),flush=True)
    print('NATIVE=NOT_RUN',flush=True)
    blocked=[]
    def deny_foreign(event,args):
        if event.startswith('socket.') or event in ('subprocess.Popen','os.system','os.exec','os.posix_spawn','os.fork','os.forkpty','os.spawn','os.startfile','pty.spawn','ctypes.dlopen'):
            blocked.append(event)
            raise AssertionError('UNEXPECTED FOREIGN OPERATION '+event)
    sys.addaudithook(deny_foreign)
    print('PROCESS_NETWORK_AUDIT_TRAP=ACTIVE',flush=True)
    sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'package')]
    label=sys.argv[1]
    names, count=(LEGACY,78) if label=='legacy' else ((NEW,70) if label=='new' else ((('test_rev18_o1.O1Tests',),48) if label=='o1' else (('test_rev18_h1.H1Tests',),42)))
    if label=='stop-v11': names,count=('test_stop_recovery_v11.StopRecoveryInteraction','test_stop_recovery_v11.StopRecoveryPrefix','test_stop_recovery_v11.StopRecoveryPhysical','test_stop_recovery_v11.StopRecoverySettlement','test_stop_recovery_v11.StopRecoveryS0H','test_stop_recovery_v11.StopRecoveryLive'),84
    if label=='sdk-v11': names,count=('test_bounded_sdk_identity_v11.SDKIdentityTests','test_bounded_sdk_identity_v11.SDKLifecycleTests','test_bounded_sdk_identity_v11.SDKSplitLifecycleTests','test_bounded_sdk_identity_v11.SDKLegacySiteLifecycleTests','test_bounded_sdk_identity_v11.ExactFix003OracleTests'),58
    suite=unittest.defaultTestLoader.loadTestsFromNames(names)
    actual=suite.countTestCases()
    print('EXPECTED_TEST_COUNT='+str(count)+' DISCOVERED='+str(actual),flush=True)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    ok=result.wasSuccessful() and actual==count and result.testsRun==count and not result.skipped and not result.expectedFailures and not blocked
    print('FOREIGN_AUDIT_EVENTS='+str(len(blocked)),flush=True)
    print('T0_SUITE='+label+' RESULT='+('PASS' if ok else 'FAIL')+' TESTS='+str(result.testsRun)+' SKIPPED='+str(len(result.skipped)),flush=True)
    print('NATIVE=NOT_RUN',flush=True)
    return 0 if ok else 1


if __name__=='__main__':
    raise SystemExit(main())
