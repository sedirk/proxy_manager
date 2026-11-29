import copy
from contextlib import nullcontext
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import MagicMock, Mock, patch

from proxyworkbench import process_routing as routing


def profile(name):
    return dict(proxies=[], rules=[dict(id='rule', name=name, enabled=True, applications=['fixture.exe'],
                                        hosts=['example.test'], ports=['443'], action='block')], default_action='direct')


class FixtureCapture:
    def __init__(self, profile, record, control_port):
        self.profile, self.record = profile, record
        self.running, self.pending, self.error = False, False, ''

    def start(self):
        self.running = True

    def stop(self):
        self.running = self.pending = False

    def alive(self):
        return self.running

    def needs_stop(self):
        return self.pending


class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.temp = self.enterContext(tempfile.TemporaryDirectory())
        self.router = routing.ProcessRouting(self.temp)
        self.login, self.creations, self.fail = False, [], []
        def startup(root, change=None):
            if change is not None:
                self.login = change
            return self.login
        def create(*args):
            obj = FixtureCapture(*args)
            self.creations.append(obj)
            if self.fail and self.fail.pop(0):
                obj.start = Mock(side_effect=ValueError('测试预检失败'))
            return obj
        self.install = self.enterContext(patch.object(routing, '_installation', return_value=(True, False, '')))
        self.enterContext(patch.object(routing, '_startup', side_effect=startup))
        self.enterContext(patch.object(routing, 'NativeCapture', side_effect=create))
        self.original, self.updated = profile('Original'), profile('Updated')
        self.router.save(self.original, expected=routing.EMPTY)

    def test_save_apply_and_enable_compare_inside_controller_lock(self):
        self.router.start(self.original)
        self.router.save(self.updated, self.original)
        for operation in (lambda: self.router.save(profile('Stale'), self.original),
                          lambda: self.router.start(self.original),
                          lambda: self.router.autostart(True, self.original)):
            with self.assertRaisesRegex(ValueError, '其他窗口'):
                operation()
        with self.assertRaisesRegex(ValueError, '先成功启动'):
            self.router.autostart(True, self.updated)
        self.assertTrue(self.router.active.alive())
        self.assertFalse(self.router.state()['engine']['applied'])
        self.assertFalse(self.router.login_file.exists())
        self.assertEqual(len(self.creations), 1)

    def test_application_failure_restores_running_profile_and_verified_login_copy(self):
        self.router.start()
        self.router.autostart(True, self.original)
        old = self.router.active
        self.router.save(self.updated)
        self.fail = [True, False]
        with self.assertRaisesRegex(ValueError, '已恢复之前.*测试预检失败'):
            self.router.start(self.updated)
        engine = self.router.state()['engine']
        self.assertTrue(engine['running'])
        self.assertFalse(engine['applied'])
        self.assertEqual(self.router.active.profile, self.original)
        self.assertEqual(self.router._profile(), self.updated)
        self.assertEqual(json.loads(self.router.login_file.read_text('utf-8')), self.original)
        # A delayed old close cannot remove a new connection using the same ID.
        event = dict(status='connected', connection_id='id', rule='rule')
        self.router.active.record(event)
        old.record(dict(event, status='closed'))
        self.assertEqual([c['rule'] for c in self.router.state()['engine']['connections']], ['Original'])
        self.assertEqual(len(self.router.state()['events']), 1)
        self.router.close()
        new = routing.ProcessRouting(self.temp)
        new.resume_login()
        self.assertEqual(new.active.profile, self.original)
        self.assertFalse(new.state()['engine']['applied'])
        new.start(self.updated)
        self.assertEqual(json.loads(new.login_file.read_text('utf-8')), self.updated)
        new.close()

    def test_failed_validation_does_not_stop_old_runtime_and_failed_rollback_reports_both(self):
        self.router.start()
        old = self.router.active
        self.router.save(self.updated)
        self.install.return_value = (False, False, '其他程序的驱动')
        with self.assertRaisesRegex(ValueError, '其他程序'):
            self.router.start()
        self.assertTrue(old.running)
        self.install.return_value = (True, False, '')
        self.fail = [True, True]
        with self.assertRaisesRegex(ValueError, '原规则也未恢复'):
            self.router.start()
        self.assertIsNone(self.router.active)
        self.assertFalse(self.router.state()['engine']['running'])

    def test_empty_match_and_protected_or_unbounded_selectors_preserve_old_capture(self):
        self.router.start()
        old = self.router.active
        self.router.save(self.updated)
        with patch.object(routing, '_bindings', return_value=[]), self.assertRaisesRegex(ValueError, '没有匹配'):
            self.router.start()
        for app in ['xray.exe', 'flowdeskbridge.exe', '*.exe', '*']:
            draft = copy.deepcopy(self.updated)
            draft['rules'][0]['applications'] = [app]
            self.router.save(draft)
            with self.assertRaises(ValueError):
                self.router.start()
        self.assertIs(self.router.active, old)
        self.assertTrue(old.running)

    def test_login_without_snapshot_never_applies_unconfirmed_draft_and_disable_always_available(self):
        self.login = True
        self.router.resume_login()
        self.assertFalse(self.router.state()['engine']['running'])
        self.assertIn('手动启动', self.router.state()['engine']['message'])
        self.router.start()
        self.assertEqual(json.loads(self.router.login_file.read_text('utf-8')), self.original)
        self.router.autostart(False)
        self.assertFalse(self.login)

    def test_unexpected_exit_clears_running_then_close_blocks_concurrent_or_late_starts(self):
        self.router.start()
        current = self.router.active
        current.record(dict(status='connected', connection_id='old', rule='rule'))
        current.running = False
        state = self.router.state()['engine']
        self.assertFalse(state['running'])
        self.assertEqual(state['connections'], [])
        self.assertIn('退出', state['message'])
        self.router.close()
        for op in (self.router.start, self.router.install, lambda: self.router.save(self.updated),
                   lambda: self.router.autostart(True)):
            with self.assertRaisesRegex(ValueError, '关闭'):
                op()
        self.router.close()

    def test_partial_shutdown_keeps_handle_for_retry_and_prevents_replacement(self):
        self.router.start()
        old = self.router.active
        old.pending, old.running = True, False
        old.stop = Mock(side_effect=routing._CleanupError('停止未完成'))
        self.router.save(self.updated)
        with self.assertRaisesRegex(ValueError, '停止未完成'):
            self.router.start()
        self.assertTrue(self.router.state()['engine']['needs_stop'])
        with self.assertRaisesRegex(ValueError, '先停止'):
            self.router.install()
        self.assertIs(self.router.active, old)
        self.assertEqual(len(self.creations), 1)
        old.stop.side_effect = None
        self.router.stop()
        self.assertIsNone(self.router.active)

    def test_installer_cancellation_and_foreign_driver_do_not_launch_installer(self):
        self.install.return_value = (False, False, '已有其他驱动')
        self.router.installer = Mock()
        self.router.installer.poll.return_value = 1223
        state = self.router.state()['engine']
        self.assertIn('已取消', state['message'])
        self.assertFalse(state['can_install'])
        with patch.object(routing.subprocess, 'Popen') as popen, self.assertRaisesRegex(ValueError, '其他驱动'):
            self.router.install()
        popen.assert_not_called()


class InstallationTests(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = self.temp / 'assets/native/FlowDeskBridge.cs'
        self.source.parent.mkdir(parents=True)
        self.source.write_bytes(b'fixture with ABI check')
        self.exe = self.temp / 'FlowDesk/PacketFilter-2.7/FlowDeskBridge.exe'
        self.exe.parent.mkdir(parents=True)
        self.exe.write_bytes(b'fixture helper')
        self.dll = self.exe.with_name('socksify.dll')
        self.dll.write_bytes(b'fixture extension')
        self.driver = self.temp / 'fixture.sys'
        self.driver.write_bytes(b'fixture approved driver bytes')
        self.marker = self.exe.parent.parent / 'packet-filter-owner.json'
        self.marker.write_text(json.dumps(dict(product=routing.DRIVER_PRODUCT, version=routing.DRIVER_VERSION)))
        self.record = self.exe.with_name('installed.json')
        self.record.write_text(json.dumps(dict(source=routing._sha(self.source), bridge=routing._sha(self.exe),
                                               library=routing._sha(self.dll))))
        self.enterContext(patch.object(routing, '_binary', return_value=self.exe))
        self.driver_lookup = self.enterContext(patch.object(routing, '_driver_file', return_value=self.driver))
        self.enterContext(patch.object(routing, '_supported', return_value=True))
        self.enterContext(patch.object(routing, 'asset_root', return_value=self.temp / 'assets'))
        self.enterContext(patch.object(routing, 'DRIVER_HASH', routing._sha(self.driver)))
        self.enterContext(patch.object(routing, 'LIB_HASH', routing._sha(self.dll)))

    def test_protected_owner_and_hashes_required_in_status_and_before_launch(self):
        for verify in (False, True):
            self.assertEqual(routing._installation(verify), (True, False, ''))
        for file in (self.marker, self.source, self.exe, self.dll, self.driver, self.record):
            with self.subTest(file=file.name):
                content = file.read_bytes()
                file.write_bytes(b'incompatible fixture')
                for verify in (False, True):
                    available, repairable, reason = routing._installation(verify)
                    self.assertFalse(available)
                    self.assertEqual(repairable, file not in (self.marker, self.driver))
                    self.assertTrue(reason)
                file.write_bytes(content)
        self.record.write_text(json.dumps(dict(source=routing._sha(self.source), bridge=routing._sha(self.exe),
                                               library=hashlib.sha256(b'different').hexdigest())))
        self.assertFalse(routing._installation()[0])

    def test_unclaimed_existing_driver_cannot_be_repaired_as_ours(self):
        self.marker.unlink()
        self.assertEqual(routing._installation(True)[:2], (False, False))
        self.driver_lookup.return_value = None
        self.assertEqual(routing._installation(True)[:2], (False, True))


class NativeLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.runtime = routing.NativeCapture(profile('Fixture'), lambda e: None, 12345)

    @staticmethod
    def child(code):
        child = Mock()
        child.stdin, child.stdout = io.StringIO(), io.StringIO()
        child.poll.return_value = code
        child.wait.return_value = code
        return child

    def test_preflight_exit_reasons_and_cancellation(self):
        for code, fragment in [(4,'另一个'), (6,'是否空闲'), (7,'已有过滤规则'), (8,'正在捕获'), (9,'网卡')]:
            with self.subTest(code=code):
                self.runtime.child = self.child(code)
                self.runtime.replies.put('EXIT')
                with self.assertRaisesRegex(ValueError, fragment):
                    self.runtime._command([], 'READY')
        self.runtime.stop()
        with self.assertRaisesRegex(ValueError, '取消'):
            self.runtime._command([], 'READY')

    def test_eof_and_failed_gate_do_not_prevent_other_gates_closing_or_retry(self):
        child = self.child(0)
        self.runtime.child = child
        first, second = Mock(), Mock()
        first.stop.side_effect = [OSError('temporary'), None]
        self.runtime.gates = {'one.exe': (first, 1), 'two.exe': (second, 2)}
        with self.assertRaisesRegex(ValueError, '监听入口'):
            self.runtime.stop()
        self.assertTrue(child.stdin.closed)
        self.assertTrue(child.stdout.closed)
        second.stop.assert_called_once()
        self.assertTrue(self.runtime.needs_stop())
        self.runtime.stop()
        self.assertFalse(self.runtime.needs_stop())
        second.stop.assert_called_once()

    def test_timed_out_owned_helper_kept_for_retry_but_gates_closed(self):
        child = self.child(None)
        child.wait.side_effect = subprocess.TimeoutExpired('fixture', 0)
        child.terminate.side_effect = PermissionError()
        self.runtime.child = child
        gate = Mock()
        self.runtime.gates = {'one.exe': (gate, 1)}
        with self.assertRaisesRegex(ValueError, '桥接进程'):
            self.runtime.stop()
        child.kill.assert_called_once()
        gate.stop.assert_called_once()
        self.assertFalse(self.runtime.alive())
        self.assertTrue(self.runtime.needs_stop())
        child.poll.return_value = 1
        self.runtime.stop()
        self.assertFalse(self.runtime.needs_stop())

    def test_stop_wakes_pending_handshake(self):
        child = self.child(0)
        self.runtime.child = child
        sent = threading.Event()
        child.stdin = Mock()
        child.stdin.flush.side_effect = sent.set
        result = []
        def handshake():
            try:
                with self.runtime.lock:
                    self.runtime._command([], 'READY', timeout=10)
            except ValueError as exc:
                result.append(str(exc))
        thread = threading.Thread(target=handshake)
        thread.start()
        self.assertTrue(sent.wait(2))
        self.runtime.stop()
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertIn('取消', result[0])


class RegistryTests(unittest.TestCase):
    def test_only_known_driver_service_image_allowed(self):
        system = Path('C:/Windows/System32')
        reg = Mock(REG_SZ=1, REG_EXPAND_SZ=2, HKEY_LOCAL_MACHINE=object())
        reg.OpenKey.side_effect = lambda *args: nullcontext(object())
        with patch.dict(sys.modules, {'winreg': reg}), patch.object(routing, '_system_directory', return_value=system):
            for image in [r'\SystemRoot\System32\drivers\ndisrd.sys', r'%SystemRoot%\SYSTEM32\drivers\ndisrd.sys',
                          str(system / 'drivers/ndisrd.sys')]:
                reg.QueryValueEx.side_effect = [(1, 4), (image, 2)]
                self.assertEqual(routing._driver_file(), system / 'drivers/ndisrd.sys')
            for kind, image in [(1,r'C:\Temp\ndisrd.sys'), (2,r'System32\drivers\ndisrd.sys'),
                                (1,r'System32\drivers\ndisrd.sys --switch')]:
                reg.QueryValueEx.side_effect = [(kind, 4), (image, 2)]
                with self.assertRaises(routing._ForeignFilter):
                    routing._driver_file()

    @unittest.skipUnless(os.name == 'nt', 'Windows Run entry')
    def test_startup_value_cannot_be_claimed_or_removed_from_another_root(self):
        reg = MagicMock()
        value = {}
        def query(*args):
            if 'command' not in value:
                raise FileNotFoundError()
            return value['command'], 1
        reg.QueryValueEx.side_effect = query
        reg.SetValueEx.side_effect = lambda *args: value.update(command=args[-1])
        reg.DeleteValue.side_effect = lambda *args: value.clear()
        with tempfile.TemporaryDirectory() as folder, patch.dict(sys.modules, {'winreg': reg}), \
                patch.dict(os.environ, {'LOCALAPPDATA': folder}):
            root, other = Path(folder) / 'space one', Path(folder) / 'other'
            self.assertTrue(routing._startup(root, True))
            self.assertTrue(routing._startup(root))
            self.assertFalse(routing._startup(other))
            for change in (True, False):
                with self.assertRaisesRegex(ValueError, '另一个工作台'):
                    routing._startup(other, change)
            self.assertTrue(routing._startup(root))
            self.assertFalse(routing._startup(root, False))
            self.assertFalse(routing._startup(root))


if __name__ == '__main__':
    unittest.main()
