import json
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock, patch

from proxyworkbench import windows_login as login


class WindowsLoginTests(unittest.TestCase):
    def run_helper(self, stdout=b'{}', code=0):
        process = Mock(returncode=code)
        process.communicate.return_value = (stdout, b'')
        creation = patch.object(subprocess, 'Popen', return_value=process)
        self.addCleanup(creation.stop)
        spawn = creation.start()
        system = Path('/windows/system32')
        for mock in (patch('proxyworkbench.process_routing._system_directory', return_value=system),
                     patch.object(os, 'name', 'nt')):
            mock.start()
            self.addCleanup(mock.stop)
        return process, spawn

    def test_read_requires_an_explicit_typed_reply(self):
        process, _ = self.run_helper()
        for bad in (b'', b'null', b'{}', b'{"blocked":false}', b'{"command":4,"blocked":false}',
                    b'{"command":null,"blocked":1}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                process.communicate.return_value = (bad, b'')
                login.read_entry()

    def test_stdin_preserves_full_command_and_never_executes_it(self):
        process, spawn = self.run_helper(b'{"command":null,"blocked":false}')
        command = '"C:\\My Apps\\测试\\FlowDesk.exe" --data-root "C:\\$(echo text)"'
        login.write_entry(None, command)
        self.assertEqual(json.loads(process.communicate.call_args.args[0]),
                         {'write': True, 'expected': None, 'command': command})
        self.assertNotIn(command, ' '.join(spawn.call_args.args[0]))
        self.assertIn('-NoProfile', spawn.call_args.args[0])

    def test_status_and_host_error_are_not_treated_as_absence(self):
        process, _ = self.run_helper(b'{"command":"old","blocked":true}')
        self.assertEqual(login.read_entry(), ('old', True))
        process.communicate.return_value = (b'{"error":"StdRegProv EnumValues returned 5"}', b'')
        with self.assertRaisesRegex(ValueError, 'returned 5'):
            login.read_entry()
        process.returncode = 8
        with self.assertRaisesRegex(ValueError, '8'):
            login.read_entry()

    def test_long_paths_cannot_be_reported_as_effective(self):
        with patch.object(login, '_exchange') as exchange:
            with self.assertRaisesRegex(ValueError, '260'):
                login.write_entry(None, 'a' * 259 + '\U0001f600')
            exchange.assert_not_called()
            login.write_entry(None, 'a' * 260)
            self.assertEqual(exchange.call_count, 1)


# Exercise PowerShell's actual CIM argument/array/null handling with an
# in-memory provider. Every invocation is shadowed; the host registry is unused.
_FAKE_PROVIDER = r"""
function Invoke-CimMethod($Namespace, $ClassName, $MethodName, $Arguments) {
    if ($Namespace -ne 'root/default' -or $ClassName -ne 'StdRegProv' -or
        $Arguments.hDefKey -ne [uint32]2147483651 -or -not $Arguments.sSubKeyName.StartsWith("$sid\")) {
        throw 'Unexpected provider or hive'
    }
    $key = $Arguments.sSubKeyName
    if ($key -ne $run -and $key -ne $approval) { throw 'Unexpected key' }
    if ($Arguments.ContainsKey('sValueName') -and $Arguments.sValueName -cne 'FlowDesk Process Routing') {
        throw 'Unexpected value'
    }
    if ($MethodName -eq 'EnumValues') {
        $type = if ($key -eq $run) { $script:kind } else { $script:approvalKind }
        if ($null -eq $type) { return @{ReturnValue=2} }
        return @{ReturnValue=0; sNames=@('Unrelated','FlowDesk Process Routing'); Types=@(1,$type)}
    }
    if ($key -eq $approval) {
        if ($MethodName -ne 'GetBinaryValue') { throw 'Tried to change Windows approval' }
        return @{ReturnValue=0; uValue=[BitConverter]::GetBytes([int]$script:flag)}
    }
    switch ($MethodName) {
        'GetStringValue' { return @{ReturnValue=0; sValue=$script:entry} }
        'CreateKey' { return @{ReturnValue=0} }
        'SetStringValue' {
            $script:kind=1
            if (-not $script:dropWrite) { $script:entry=$Arguments.sValue }
            return @{ReturnValue=0}
        }
        'DeleteValue' { $script:kind=$null; $script:entry=$null; return @{ReturnValue=0} }
        default { throw 'Unexpected registry operation' }
    }
}
"""


@unittest.skipUnless(os.name == 'nt', 'Windows PowerShell fixture')
class SimulatedProviderTests(unittest.TestCase):
    def fixture(self, initial, expected, command):
        from proxyworkbench.process_routing import _system_directory
        shell = _system_directory() / 'WindowsPowerShell/v1.0/powershell.exe'
        script = _FAKE_PROVIDER + '\n' + initial + '\n' + login._SCRIPT
        result = subprocess.run([str(shell), '-NoProfile', '-NonInteractive', '-Command', script],
                                input=json.dumps({'write': True, 'expected': expected, 'command': command}),
                                capture_output=True, text=True, encoding='utf-8', timeout=15,
                                creationflags=subprocess.CREATE_NO_WINDOW)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_compare_update_and_delete(self):
        command = '"C:\\中文 路径\\FlowDesk.exe"'
        self.assertEqual(self.fixture('', None, command), {'command': command, 'blocked': False})
        old = "$script:entry='old';$script:kind=1"
        self.assertEqual(self.fixture(old, 'old', None), {'command': None, 'blocked': False})
        self.assertEqual(self.fixture(old, None, command)['error'], 'REGISTRATION_CHANGED')
        self.assertEqual(self.fixture(old + ';$script:dropWrite=$true', 'old', command)['error'],
                         'REGISTRATION_NOT_VERIFIED')

    def test_refuse_conflicting_type_and_disabled_state(self):
        self.assertEqual(self.fixture('$script:kind=2', None, 'new')['error'],
                         'Unexpected registry value type')
        disabled = '$script:flag=3;$script:approvalKind=3'
        self.assertEqual(self.fixture(disabled, None, 'new')['error'], 'DISABLED_BY_WINDOWS')
        self.assertEqual(self.fixture(disabled + ";$script:kind=1;$script:entry='old'", 'old', None),
                         {'command': None, 'blocked': True})


if __name__ == '__main__':
    unittest.main()
