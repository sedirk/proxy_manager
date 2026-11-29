"""Per-application TCP gateway for a trusted local transparent routing engine.

The SOCKS peer supplies the original destination. If it only has an IP and
rule order requires a name, the gateway can read the first TLS ClientHello or
HTTP/1 Host. These are client assertions, not DNS or proof of service health.
TLS is never terminated. A recognized incomplete/opaque hello (including
ECH) cannot satisfy a name-dependent decision. Server-first protocols can use
their IP route. No application payload or request path goes to the event log.
"""
from __future__ import annotations

import contextlib
import hmac
import ipaddress
from pathlib import PureWindowsPath
import re
import select
import socket
import socketserver
import threading
import time
from uuid import uuid4

from . import relay
from .policy import normalize_host
from .process_rules import match_rule, match_transport, matches_application, may_need_domain, normalize_profile


_HANDSHAKE_TIMEOUT = 4.0
_FIRST_BYTE_WAIT = 0.5
_DIAL_TIMEOUT = 6.0
_MAX_PREFIX = 65536
_BUFFER = 65536
_MAX_CONNECTIONS = 96
# On these client-first TLS services, waiting for a server greeting would
# needlessly open a direct TCP socket before the requested hostname is known.
_TLS_FIRST_PORTS = frozenset((443, 465, 636, 853, 989, 990, 992, 993, 994, 995, 8443))
_METHODS = (b'GET ', b'HEAD ', b'POST ', b'PUT ', b'DELETE ', b'PATCH ', b'OPTIONS ', b'TRACE ')
_SOCKS_SUCCESS = b'\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00'


class _UnknownName(ValueError):
    pass


class _UnknownApplication(ValueError):
    pass


class _UnauthorizedPeer(ValueError):
    pass


class _RejectedRequest(ValueError):
    def __init__(self, reply):
        self.reply = reply


def _exact(sock, length, deadline):
    result = bytearray()
    while len(result) < length:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError()
        sock.settimeout(remaining)
        chunk = sock.recv(length - len(result))
        if not chunk:
            raise EOFError()
        result.extend(chunk)
    return bytes(result)


def _source_port_auth(client, deadline, password):
    """The native helper encodes the original application's local TCP port as its RFC 1929 username."""
    version, username_len = _exact(client, 2, deadline)
    if version != 1:
        client.sendall(b'\x01\x01')
        raise _UnauthorizedPeer()
    username = _exact(client, username_len, deadline)
    password_len = _exact(client, 1, deadline)[0]
    presented = _exact(client, password_len, deadline)
    valid_secret = hmac.compare_digest(password, presented)
    source_port = int(username) if re.fullmatch(rb'[1-9][0-9]{0,4}', username) else 0
    if not valid_secret or not 1 <= source_port <= 65535:
        client.sendall(b'\x01\x01')
        raise _UnauthorizedPeer()
    client.sendall(b'\x01\x00')
    return source_port


def _socks_destination(client, native_password):
    deadline = time.monotonic() + _HANDSHAKE_TIMEOUT
    version, count = _exact(client, 2, deadline)
    if version != 5:
        raise ValueError()
    methods = _exact(client, count, deadline)
    method = 2 if native_password is not None else 0
    if method not in methods:
        client.sendall(b'\x05\xff')
        raise _UnauthorizedPeer()
    client.sendall(bytes((5, method)))
    source_port = _source_port_auth(client, deadline, native_password) if method == 2 else None
    version, command, reserved, kind = _exact(client, 4, deadline)
    if version != 5 or reserved or command != 1:
        raise _RejectedRequest(7)
    if kind == 3:
        if native_password is not None:
            # The native packet engine has an IP tuple. A supplied DNS name
            # cannot be used to establish ownership of the original socket.
            raise _RejectedRequest(8)
        size = _exact(client, 1, deadline)[0]
        try:
            host = normalize_host(_exact(client, size, deadline).decode('ascii'))
        except ValueError:
            raise _RejectedRequest(8) from None
    elif kind in (1, 4):
        host = str(ipaddress.ip_address(_exact(client, 4 if kind == 1 else 16, deadline)))
    else:
        raise _RejectedRequest(8)
    port = int.from_bytes(_exact(client, 2, deadline), 'big')
    if not port:
        raise _RejectedRequest(8)
    return host, port, source_port


class _Fields:
    """Length-checked reader for the variable-length ClientHello fields."""
    def __init__(self, data):
        self.data = memoryview(data)

    def take(self, count):
        if count > len(self.data):
            raise _UnknownName()
        value, self.data = self.data[:count], self.data[count:]
        return value

    def vector(self, width):
        return self.take(int.from_bytes(self.take(width), 'big'))


def _dns_name(data):
    try:
        name = bytes(data).decode('ascii')
        if not re.fullmatch(r'[a-zA-Z0-9.-]+', name) or name.endswith('..'):
            raise ValueError()
        host = normalize_host(name)
    except ValueError:
        raise _UnknownName() from None
    # SNI HostName carries a DNS hostname. Do not reinterpret numeric spellings
    # or socket addresses as independent DNS evidence.
    if re.fullmatch(r'(?:0x[\da-f]+|\d+)(?:\.(?:0x[\da-f]+|\d+)){0,3}', host):
        raise _UnknownName()
    return host


def _client_hello_name(body):
    record = _Fields(body)
    version_random = record.take(34)
    if version_random[0] != 3 or len(record.vector(1)) > 32:
        raise _UnknownName()
    ciphers = record.vector(2)
    if not ciphers or len(ciphers) % 2 or not record.vector(1) or not record.data:
        raise _UnknownName()
    extensions = _Fields(record.vector(2))
    if record.data:
        raise _UnknownName()
    name = None
    saw_names = False
    while extensions.data:
        kind = int.from_bytes(extensions.take(2), 'big')
        payload = extensions.vector(2)
        if kind in (0xfe0d, 0xffce):  # Encrypted ClientHello / earlier encrypted SNI
            raise _UnknownName()
        if kind == 0:
            if saw_names:
                raise _UnknownName()
            saw_names = True
            entry = _Fields(payload)
            names = _Fields(entry.vector(2))
            if entry.data:
                raise _UnknownName()
            while names.data:
                name_type = names.take(1)[0]
                value = names.vector(2)
                if name_type == 0:
                    if name is not None:
                        raise _UnknownName()
                    name = _dns_name(value)
    if name is None:
        raise _UnknownName()
    return name


def _read_client_hello(client, deadline):
    wire = bytearray(b'\x16')
    handshake = bytearray()
    while len(wire) <= _MAX_PREFIX:
        header = _exact(client, 4, deadline)
        length = int.from_bytes(header[2:4], 'big')
        if header[0] != 3 or not 0 < length <= 16384 or len(wire) + 4 + length > _MAX_PREFIX:
            raise _UnknownName()
        wire.extend(header)
        chunk = _exact(client, length, deadline)
        wire.extend(chunk)
        handshake.extend(chunk)
        if len(handshake) >= 4:
            size = int.from_bytes(handshake[1:4], 'big')
            if handshake[0] != 1 or size > _MAX_PREFIX - 4:
                raise _UnknownName()
            if len(handshake) >= 4 + size:
                return _client_hello_name(memoryview(handshake)[4:4 + size]), bytes(wire)
        if _exact(client, 1, deadline) != b'\x16':
            raise _UnknownName()
        wire.append(22)
    raise _UnknownName()


def _http_name(header, port):
    lines = header.split(b'\r\n')
    parts = lines[0].split(b' ')
    if (len(parts) != 3 or parts[2] not in (b'HTTP/1.0', b'HTTP/1.1') or
            not (parts[1].startswith(b'/') or parts[1] == b'*')):
        return None  # An absolute-form request may already be going to a proxy.
    hosts = []
    for line in lines[1:]:
        key, sep, value = line.partition(b':')
        if not sep or key.strip() != key or line[:1] in (b' ', b'\t'):
            raise _UnknownName()
        if key.lower() == b'host':
            hosts.append(value.strip(b' \t'))
    if len(hosts) != 1:
        raise _UnknownName()
    value = hosts[0]
    # Numeric Hosts are redundant evidence. Port numbers in Host never override
    # the port the application actually contacted.
    if value.startswith(b'['):
        if not re.fullmatch(rb'\[[0-9A-Fa-f:.]+\](?::[0-9]{1,5})?', value):
            raise _UnknownName()
        return None
    name, sep, explicit_port = value.partition(b':')
    if sep and (not re.fullmatch(rb'[0-9]{1,5}', explicit_port) or int(explicit_port) != port):
        raise _UnknownName()
    try:
        ipaddress.ip_address(name.decode('ascii'))
        return None
    except (ValueError, UnicodeError):
        return _dns_name(name)


def _first_message(client, port):
    deadline = time.monotonic() + _HANDSHAKE_TIMEOUT
    first = _exact(client, 1, deadline)
    try:
        if first == b'\x16':
            return _read_client_hello(client, deadline)
        prefix = bytearray(first)
        while any(prefix.startswith(method) or method.startswith(prefix) for method in _METHODS):
            end = prefix.find(b'\r\n\r\n')
            if end >= 0:
                return _http_name(bytes(prefix[:end]), port), bytes(prefix)
            remaining = deadline - time.monotonic()
            if remaining <= 0 or len(prefix) >= 32768:
                raise _UnknownName()
            client.settimeout(remaining)
            chunk = client.recv(min(4096, 32768 - len(prefix)))
            if not chunk:
                raise EOFError()
            prefix.extend(chunk)
        return None, bytes(prefix)
    except TimeoutError:
        raise _UnknownName() from None


def _half_close(sock):
    with contextlib.suppress(OSError):
        sock.shutdown(socket.SHUT_WR)


def _bridge(left, right):
    """Forward both directions with bounded buffers and independent TCP FINs."""
    opposite = {left: right, right: left}
    outgoing = {left: bytearray(), right: bytearray()}
    reading = set(opposite)
    for sock in opposite:
        sock.setblocking(False)
    while reading or any(outgoing.values()):
        inputs = [s for s in reading if len(outgoing[opposite[s]]) < _BUFFER]
        outputs = [s for s in outgoing if outgoing[s]]
        readable, writable, _ = select.select(inputs, outputs, [], 10)
        for sock in readable:
            peer = opposite[sock]
            try:
                data = sock.recv(_BUFFER - len(outgoing[peer]))
            except BlockingIOError:
                continue
            if data:
                outgoing[peer].extend(data)
            else:
                reading.discard(sock)
                if not outgoing[peer]:
                    _half_close(peer)
        for sock in writable:
            try:
                sent = sock.send(outgoing[sock])
            except BlockingIOError:
                continue
            if not sent:
                raise EOFError()
            del outgoing[sock][:sent]
            if not outgoing[sock] and opposite[sock] not in reading:
                _half_close(sock)


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.gate._handle(self.server, self.request, self.client_address[1])


class _Listener(socketserver.ThreadingTCPServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, gate):
        self.gate = gate
        self.lock = threading.Condition()
        self.stopped = False
        self.dialing = 0
        self.sockets = set()
        self.capacity = threading.BoundedSemaphore(_MAX_CONNECTIONS)
        super().__init__(('127.0.0.1', 0), _Handler)

    def server_bind(self):
        if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def track(self, sock):
        with self.lock:
            if self.stopped:
                sock.close()
                raise EOFError()
            self.sockets.add(sock)
        return sock

    def release(self, sock):
        with self.lock:
            self.sockets.discard(sock)
        sock.close()

    def process_request(self, request, client_address):
        if not self.capacity.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            self.track(request)
            super().process_request(request, client_address)
        except BaseException:
            self.release(request)
            self.capacity.release()
            if not self.stopped:
                raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.release(request)
            self.capacity.release()

    def close_connections(self):
        with self.lock:
            self.stopped = True
            sockets = list(self.sockets)
        for sock in sockets:
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            sock.close()

    @contextlib.contextmanager
    def dialing_slot(self):
        with self.lock:
            if self.stopped:
                raise EOFError()
            self.dialing += 1
        try:
            yield
        finally:
            with self.lock:
                self.dialing -= 1
                self.lock.notify_all()

    def finish_dials(self):
        with self.lock:
            self.lock.wait_for(lambda: not self.dialing)


class TransportGate:
    """Run an engine-authenticated SOCKS5 CONNECT endpoint on IPv4 loopback.

    resolve_application, when supplied, must return the actual executable path
    for the original destination or None for an ambiguous owner. In native
    mode the resolver also receives the authenticated original source port.
    deny_ports may be callable to include sibling listeners allocated after
    this gate started.
    """
    def __init__(self, profile, application, event_callback, peer_allowed, deny_ports=(),
                 resolve_application=None, native_password=None):
        self.profile = normalize_profile(profile)
        self.proxies = {p['id']: {k: p[k] for k in ('type', 'host', 'port')}
                        for p in self.profile['proxies']}
        self.application = application
        self.event_callback = event_callback
        self.peer_allowed = peer_allowed
        self.deny_ports = deny_ports if callable(deny_ports) else tuple(deny_ports)
        self.resolve_application = resolve_application
        if native_password is not None:
            if isinstance(native_password, str) and native_password.isascii():
                native_password = native_password.encode('ascii')
            if not isinstance(native_password, bytes) or not 1 <= len(native_password) <= 255:
                raise ValueError('本机分流组件口令格式无效')
            if not callable(peer_allowed) or not callable(resolve_application):
                raise ValueError('本机分流组件需要核对桥接进程及原始连接归属')
            if (not isinstance(application, str) or any(c in application for c in '*?') or
                    not application.lower().endswith('.exe')):
                raise ValueError('本机分流组件需要明确的程序文件名或路径')
        self._native_password = native_password
        self._lifecycle = threading.Lock()
        self._server = None
        self._thread = None

    def start(self):
        with self._lifecycle:
            if self._server is None:
                server = _Listener(self)
                thread = threading.Thread(target=server.serve_forever, args=(0.1,),
                                          name='flowdesk-transport', daemon=True)
                try:
                    thread.start()
                except BaseException:
                    server.server_close()
                    raise
                self._server, self._thread = server, thread
            return self._server.server_address[1]

    def stop(self):
        with self._lifecycle:
            if self._server is not None:
                server, thread = self._server, self._thread
                server.close_connections()
                server.shutdown()
                server.server_close()
                thread.join()
                server.finish_dials()
                self._server = self._thread = None

    def _connect(self, server, rule, dial_host, port, timeout=_DIAL_TIMEOUT):
        if rule and rule['action'] == 'block':
            raise _RejectedRequest(2)
        target = self.proxies[rule['proxy_id']] if rule and rule['action'] == 'proxy' else {'type': 'direct'}
        ports = self.deny_ports() if callable(self.deny_ports) else self.deny_ports
        with server.dialing_slot():
            sock = relay.connect_target(target, dial_host, port, timeout,
                                        forbidden_ports={*ports, server.server_address[1]})
            return server.track(sock)

    def _resolve(self, address, port, source_port):
        if self.resolve_application is None:
            return self.application
        try:
            if self._native_password is None:
                path = self.resolve_application(address, port)
            else:
                path = self.resolve_application(address, port, source_port)
                if not matches_application(path, self.application):
                    raise _UnknownApplication()
            if isinstance(path, str) and PureWindowsPath(path).is_absolute() and not any(
                    c in path for c in '*?\x00\r\n'):
                return path
        except Exception:
            pass
        raise _UnknownApplication()

    def _emit(self, server, facts, status):
        if not server.stopped:
            with contextlib.suppress(Exception):
                self.event_callback(dict(time=time.time(), **facts, status=status))

    def _handle(self, server, client, peer_port):
        upstream = None
        optimistic = False
        facts = dict(connection_id=uuid4().hex,
                     application=self.application if self.resolve_application is None else None, host=None,
                     port=None, action=None, rule=None)
        try:
            try:
                allowed = self.peer_allowed(peer_port, server.server_address[1])
            except Exception:
                allowed = False
            if allowed is not True:
                return
            original, port, source_port = _socks_destination(client, self._native_password)
            facts.update(host=original, port=port)
            application = self._resolve(original, port, source_port)
            facts['application'] = application
            try:
                address = ipaddress.ip_address(original)
            except ValueError:
                address = None
            seen, prefix = None, b''
            if address is None:
                rule, dial = match_rule(self.profile, application, original, port), original
            else:
                rule, dial = match_transport(self.profile, application, original, port)
                if may_need_domain(self.profile, application, original, port):
                    # The engine only releases the application's first bytes
                    # after its internal SOCKS handshake. This response is not
                    # recorded as an upstream or application success.
                    client.sendall(_SOCKS_SUCCESS)
                    optimistic = True
                    client_wait = _HANDSHAKE_TIMEOUT if port in _TLS_FIRST_PORTS else _FIRST_BYTE_WAIT
                    if select.select([client], [], [], client_wait)[0]:
                        seen, prefix = _first_message(client, port)
                    elif port in _TLS_FIRST_PORTS:
                        raise _UnknownName()
                    else:
                        # A protocol such as SSH can wait for the server's
                        # greeting. Even after a delayed client starts, never
                        # forward its bytes to this tentative IP route before
                        # re-evaluating the first message.
                        try:
                            upstream = self._connect(server, rule, dial, port, timeout=2)
                        except (_RejectedRequest, relay.RelayError, OSError):
                            if not select.select([client], [], [], _FIRST_BYTE_WAIT)[0]:
                                facts.update(action=rule['action'] if rule else 'direct',
                                             rule=rule['id'] if rule else None)
                                raise
                        readable = select.select([client, upstream] if upstream else [client],
                                                 [], [], _HANDSHAKE_TIMEOUT)[0]
                        if client in readable:
                            seen, prefix = _first_message(client, port)
                        elif not readable:
                            raise _UnknownName()
                    matched, selected_dial = match_transport(self.profile, application, original, port, seen)
                    if upstream is not None and (matched != rule or selected_dial != dial):
                        server.release(upstream)
                        upstream = None
                    rule, dial = matched, selected_dial
            facts.update(host=seen or original, rule=rule['id'] if rule else None,
                         action=rule['action'] if rule else 'direct')
            if upstream is None:
                upstream = self._connect(server, rule, dial, port)
            if not optimistic:
                client.sendall(_SOCKS_SUCCESS)
                optimistic = True
            if prefix:
                upstream.sendall(prefix)
            self._emit(server, facts, 'connected')
            _bridge(client, upstream)
            self._emit(server, facts, 'closed')
        except _UnauthorizedPeer:
            return
        except (_RejectedRequest, relay.RelayError, OSError, ValueError, EOFError) as error:
            code = error.reply if isinstance(error, _RejectedRequest) else 1
            if not optimistic and isinstance(error, (_RejectedRequest, relay.RelayError, _UnknownApplication)):
                with contextlib.suppress(OSError):
                    client.sendall(bytes((5, code)) + _SOCKS_SUCCESS[2:])
            status = ('unidentified' if isinstance(error, (_UnknownName, _UnknownApplication)) else
                      'blocked' if code == 2 else 'failed')
            self._emit(server, facts, status)
        finally:
            if upstream is not None:
                server.release(upstream)
