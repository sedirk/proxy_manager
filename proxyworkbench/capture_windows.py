"""Read socket ownership from Windows IP Helper without inspecting process memory."""
from __future__ import annotations

import ctypes
from ctypes import wintypes as w
import ipaddress
import os
from pathlib import PureWindowsPath
import socket
from functools import lru_cache

from .process_rules import matches_application


@lru_cache(maxsize=1)
def _apis():
    ip = ctypes.WinDLL('iphlpapi', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    ip.GetExtendedTcpTable.argtypes = [w.LPVOID, ctypes.POINTER(w.DWORD), w.BOOL, w.ULONG, ctypes.c_int, w.ULONG]
    ip.GetExtendedTcpTable.restype = w.DWORD
    kernel.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
    kernel.OpenProcess.restype = w.HANDLE
    kernel.QueryFullProcessImageNameW.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR, ctypes.POINTER(w.DWORD)]
    kernel.CloseHandle.argtypes = [w.HANDLE]
    kernel.ProcessIdToSessionId.argtypes = [w.DWORD, ctypes.POINTER(w.DWORD)]
    kernel.CompareStringOrdinal.argtypes = [w.LPCWSTR, ctypes.c_int, w.LPCWSTR, ctypes.c_int, w.BOOL]
    return ip, kernel


class _Tcp4(ctypes.Structure):
    _fields_ = [(k, w.DWORD) for k in ('state', 'local', 'lport', 'remote', 'rport', 'pid')]


class _Tcp6(ctypes.Structure):
    _fields_ = [('local', ctypes.c_ubyte * 16), ('lscope', w.DWORD), ('lport', w.DWORD),
                ('remote', ctypes.c_ubyte * 16), ('rscope', w.DWORD), ('rport', w.DWORD),
                ('state', w.DWORD), ('pid', w.DWORD)]


def _tcp_rows(v6=False):
    api, _ = _apis()
    row_type = _Tcp6 if v6 else _Tcp4
    length = w.DWORD(32768)
    for _ in range(4):
        if length.value > 32 * 1024 * 1024:
            break
        buf = ctypes.create_string_buffer(length.value)
        err = api.GetExtendedTcpTable(buf, ctypes.byref(length), False, socket.AF_INET6 if v6 else socket.AF_INET, 5, 0)
        if err == 122:  # table grew
            continue
        if err:
            break
        count = w.DWORD.from_buffer(buf).value
        if 4 + count * ctypes.sizeof(row_type) > len(buf):
            break
        return (row_type * count).from_buffer(buf, 4)
    raise OSError('无法核对 Windows TCP 连接归属')


def local_peer_is(pid, peer_port, listen_port):
    return bool(pid) and any(
        r.pid == pid and r.state == 5 and r.local == 0x0100007f and r.remote == 0x0100007f
        and socket.ntohs(r.lport & 65535) == peer_port and socket.ntohs(r.rport & 65535) == listen_port
        for r in _tcp_rows())


def _image(pid):
    _, kernel = _apis()
    handle = kernel.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        own_session, session = w.DWORD(), w.DWORD()
        if not (kernel.ProcessIdToSessionId(os.getpid(), ctypes.byref(own_session)) and
                kernel.ProcessIdToSessionId(pid, ctypes.byref(session)) and session.value == own_session.value):
            return None
        n = w.DWORD(32768)
        out = ctypes.create_unicode_buffer(n.value)
        return out.value if kernel.QueryFullProcessImageNameW(handle, 0, out, ctypes.byref(n)) else None
    finally:
        kernel.CloseHandle(handle)


def _socket_owner(dest, port, source_port):
    """Find one live original socket. A second local address or scope is ambiguous."""
    v6 = dest.version == 6
    expected = dest.packed if v6 else int.from_bytes(dest.packed, 'little')
    owner = None
    for row in _tcp_rows(v6):
        if (socket.ntohs(row.lport & 65535) != source_port or socket.ntohs(row.rport & 65535) != port
                or (bytes(row.remote) if v6 else row.remote) != expected):
            continue
        # Even a second row from the same PID can be a different connection on
        # another local interface. Never discard a candidate based on its image.
        if owner is not None or not row.pid or row.state not in (3, 4, 5):
            return None
        owner = (row.pid, bytes(row.local), row.lscope, row.rscope) if v6 else (row.pid, row.local)
    return owner


def original_image(selector, address, port, source_port):
    """Verify the native peer's original socket and same-session executable.

    The source port comes from the authenticated native connection. Windows
    preserves the original remote endpoint in the owning application's TCP table.
    Recheck the socket after inspecting its image; reject ambiguous snapshots.
    """
    if (type(source_port) is not int or not 1 <= source_port <= 65535 or
            type(port) is not int or not 1 <= port <= 65535 or
            not isinstance(selector, str) or not selector.lower().endswith('.exe') or
            any(c in selector for c in '*?') or not isinstance(address, str) or '%' in address):
        return None
    try:
        dest = ipaddress.ip_address(address)
    except ValueError:
        return None
    try:
        owner = _socket_owner(dest, port, source_port)
        if owner is None:
            return None
        path = _image(owner[0])
        if (not isinstance(path, str) or not PureWindowsPath(path).is_absolute() or
                not matches_application(path, selector)):
            return None
        if os.name == 'nt':
            wanted = selector.replace('/', '\\')
            actual = path.replace('/', '\\') if '\\' in wanted else PureWindowsPath(path).name
            # Unicode lowercasing may collapse distinct Windows filenames.
            # Use the OS ordinal comparison for the final identity check.
            if _apis()[1].CompareStringOrdinal(actual, -1, wanted, -1, True) != 2:  # CSTR_EQUAL
                return None
        return path if _socket_owner(dest, port, source_port) == owner else None
    except OSError:
        return None
