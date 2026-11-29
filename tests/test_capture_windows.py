import ipaddress
import os
import socket
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from proxyworkbench import capture_windows as capture


APP = r'C:\Apps\client.exe'
REMOTE = '192.0.2.8'
SOURCE_PORT = 51002


def row(pid=31, source_port=SOURCE_PORT, address=REMOTE, port=443, local=None, state=5, scope=0):
    dest = ipaddress.ip_address(address)
    source = ipaddress.ip_address(local or ('192.0.2.70' if dest.version == 4 else '2001:db8::70'))
    def wire(endpoint):
        return endpoint.packed if dest.version == 6 else int.from_bytes(endpoint.packed, 'little')
    return SimpleNamespace(pid=pid, remote=wire(dest), rport=socket.htons(port), state=state,
                           local=wire(source), lport=socket.htons(source_port), lscope=scope, rscope=scope)


class CaptureOwnerTests(unittest.TestCase):
    def test_different_programs_same_remote_are_distinguished_by_native_source_port(self):
        rows = [row(pid=808, source_port=51718), row(), row(pid=809, port=80)]
        with patch.object(capture, '_tcp_rows', return_value=rows), patch.object(capture, '_image', return_value=APP) as image:
            self.assertEqual(capture.original_image('CLIENT.EXE', REMOTE, 443, SOURCE_PORT), APP)
            image.assert_called_once_with(31)
            self.assertIsNone(capture.original_image(APP, REMOTE, 443, 40000))

    def test_reused_port_on_other_interface_or_unreadable_candidate_rejects_all(self):
        candidates = [row(pid=32, local='192.0.2.71'), row(pid=31, local='192.0.2.71'),
                      row(pid=0, local='192.0.2.71'), row(pid=32, local='192.0.2.71', state=11)]
        for other in candidates:
            for rows in ([row(), other], [other, row()]):
                with patch.object(capture, '_tcp_rows', return_value=rows), patch.object(capture, '_image') as image:
                    self.assertIsNone(capture.original_image(APP, REMOTE, 443, SOURCE_PORT))
                    image.assert_not_called()

    def test_only_exact_executable_in_current_session_qualifies(self):
        with patch.object(capture, '_tcp_rows', return_value=[row()]):
            for selector, actual in [(APP, APP + '.old.exe'), (APP, APP + r'\confusing.exe'),
                                     (APP, r'C:\Other\client.exe'), ('client.exe', 'client.exe'),
                                     ('client.exe', APP + '.old.exe'), (APP, None), (r'C:\*\client.exe', APP)]:
                with patch.object(capture, '_image', return_value=actual):
                    self.assertIsNone(capture.original_image(selector, REMOTE, 443, SOURCE_PORT))

    def test_ipv6_scope_or_pid_change_invalidates_snapshot(self):
        dest = 'fe80::ff'
        initial = row(address=dest, scope=2)
        for second in ([], [row(address=dest, scope=3)], [row(address=dest, pid=41, scope=2)],
                       [initial, row(address=dest, scope=3)]):
            with patch.object(capture, '_tcp_rows', side_effect=[[initial], second]), patch.object(capture, '_image', return_value=APP):
                self.assertIsNone(capture.original_image(APP, dest, 443, SOURCE_PORT))
        with patch.object(capture, '_tcp_rows', return_value=[initial]) as rows, patch.object(capture, '_image', return_value=APP):
            self.assertEqual(capture.original_image(APP.upper(), dest, 443, SOURCE_PORT), APP)
            self.assertTrue(all(call.args == (True,) for call in rows.call_args_list))

    def test_foreign_session_cannot_supply_an_image_and_handle_is_closed(self):
        kernel = Mock()
        kernel.OpenProcess.return_value = 32
        def session(pid, pointer):
            pointer._obj.value = 1 if pid == os.getpid() else 2
            return True
        kernel.ProcessIdToSessionId.side_effect = session
        with patch.object(capture, '_apis', return_value=(None, kernel)):
            self.assertIsNone(capture._image(os.getpid() + 1))
        kernel.QueryFullProcessImageNameW.assert_not_called()
        kernel.CloseHandle.assert_called_once_with(32)

    @unittest.skipUnless(os.name == 'nt', 'Windows IP Helper')
    def test_running_process_loopback_tuple_matches_windows_owner_table(self):
        path = capture._image(os.getpid())
        self.assertTrue(path)
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            with socket.create_connection(listener.getsockname(), 2) as client:
                peer, _ = listener.accept()
                with peer:
                    dest, port = listener.getsockname()
                    self.assertEqual(capture.original_image(path, dest, port, client.getsockname()[1]), path)
                    self.assertIsNone(capture.original_image(path, dest, port, port))


if __name__ == '__main__':
    unittest.main()
