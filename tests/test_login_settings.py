import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from proxyworkbench import login_settings as login


@unittest.skipUnless(os.name == 'nt', 'Windows startup')
class LoginSettingsTests(unittest.TestCase):
    def setUp(self):
        self.folder = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LOCALAPPDATA=self.folder))
        self.entry, self.blocked = None, False
        self.read = self.enterContext(patch.object(login.windows_login, 'read_entry',
                                                   side_effect=lambda: (self.entry, self.blocked)))
        def write(expected, new):
            self.assertEqual(expected, self.entry)
            self.entry = new
        self.write = self.enterContext(patch.object(login.windows_login, 'write_entry', side_effect=write))
        self.settings = login.LoginSettings(Path(self.folder) / 'space one')

    def test_app_and_routing_share_one_entry_and_can_be_reopened(self):
        self.assertFalse(self.settings.state()['enabled'])
        self.settings.set_enabled(True)
        self.assertTrue(self.settings.state()['enabled'])
        self.assertFalse(self.settings.routing_enabled())
        self.settings.set_enabled(True, routing=True)
        reopened = login.LoginSettings(self.settings.root)
        self.assertTrue(reopened.state()['restore_routing'])
        reopened.set_enabled(True)
        self.assertTrue(reopened.routing_enabled())
        reopened.set_enabled(False, routing=True)
        self.assertTrue(self.settings.state()['enabled'])
        self.assertFalse(self.settings.routing_enabled())
        reopened.set_enabled(False)
        self.assertFalse(self.settings.state()['enabled'])
        reopened.set_enabled(False, routing=True)
        self.assertIsNone(self.entry)

    def test_foreign_root_is_never_claimed_or_removed(self):
        self.settings.set_enabled(True, routing=True)
        other = login.LoginSettings(Path(self.folder) / 'other')
        self.assertFalse(other.state()['available'])
        for enabled in (True, False):
            with self.assertRaisesRegex(ValueError, '另一个工作台'):
                other.set_enabled(enabled)
        self.assertTrue(self.settings.routing_enabled())

    def test_system_disabled_read_failure_and_login_record(self):
        self.entry = self.settings.commands['routing']
        self.blocked = True
        self.assertFalse(self.settings.state()['enabled'])
        self.assertFalse(self.settings.state()['available'])
        with self.assertRaisesRegex(ValueError, '任务管理器'):
            self.settings.set_enabled(True)
        self.settings.root.joinpath('.local').mkdir(parents=True)
        login.record_login(self.settings.root, 'error', '示例启动失败')
        self.assertEqual(self.settings.state()['last_login']['message'], '示例启动失败')
        self.read.side_effect = ValueError('provider unavailable')
        with self.assertRaisesRegex(ValueError, 'provider unavailable'):
            self.settings.state()
        self.write.assert_not_called()
