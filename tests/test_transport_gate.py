"""Real loopback SOCKS/HTTP sockets; the original internet addresses are fixtures."""
import contextlib
import ipaddress
import json
import socket
import socketserver
import ssl
import struct
import threading
import time
import unittest
from unittest.mock import patch

from proxyworkbench import relay
from proxyworkbench.transport_gate import TransportGate


APP = r'C:\Apps\stable\client.exe'
OTHER = r'C:\Apps\other\client.exe'
IP = '192.0.2.42'
V6 = '2001:db8::42'
DOMAIN = 'wanted.example'


def exact(sock, n):
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise EOFError()
        data.extend(chunk)
    return bytes(data)


def hello(host):
    output = ssl.MemoryBIO()
    with contextlib.suppress(ssl.SSLWantReadError):
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).wrap_bio(
            ssl.MemoryBIO(), output, server_hostname=host).do_handshake()
    return output.read()


def with_ech(data):
    body = data[9:]
    key = 34
    key += 1 + body[key]
    key += 2 + int.from_bytes(body[key:key + 2], 'big')
    key += 1 + body[key]
    extensions = body[key + 2:] + b'\xfe\x0d\x00\x01\x00'
    body = body[:key] + struct.pack('!H', len(extensions)) + extensions
    hs = b'\x01' + len(body).to_bytes(3, 'big') + body
    return data[:3] + struct.pack('!H', len(hs)) + hs


def rule(ident='scoped', action='proxy', hosts=None, ports=None, applications=None):
    values = dict(id=ident, name=ident, action=action, enabled=True,
                  hosts=[DOMAIN] if hosts is None else hosts, ports=['443'] if ports is None else ports,
                  applications=[APP] if applications is None else applications)
    if action == 'proxy':
        values['proxy_id'] = 'loop'
    return values


class TestServer(socketserver.ThreadingTCPServer):
    __test__ = False
    daemon_threads = True


class Fixture(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            if self.server.proxy:
                header = bytearray()
                while not header.endswith(b'\r\n\r\n'):
                    header.extend(exact(self.request, 1))
                self.server.connects.append(header.split(b'\r\n', 1)[0].decode())
                if self.server.reject:
                    self.request.sendall(b'HTTP/1.1 403 Nope\r\n\r\n')
                    return
                self.request.sendall(b'HTTP/1.1 200 OK\r\n\r\n')
            if self.server.greeting:
                self.request.sendall(self.server.greeting)
            self.server.ready.set()
            while chunk := self.request.recv(65536):
                self.server.received.extend(chunk)
                self.request.sendall(chunk)
            if self.server.final:
                self.request.sendall(self.server.final)
        except (OSError, EOFError):
            return


class TransportTests(unittest.TestCase):
    def server(self, proxy=False):
        srv = TestServer(('127.0.0.1', 0), Fixture)
        srv.proxy = proxy
        srv.connects, srv.received = [], bytearray()
        srv.ready = threading.Event()
        srv.greeting = srv.final = b''
        srv.reject = False
        thread = threading.Thread(target=srv.serve_forever, args=(.02,), daemon=True)
        thread.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv

    def setUp(self):
        self.echo, self.proxy = self.server(), self.server(True)
        self.events, self.dials = [], []
        connect = relay.connect_target
        # Only transport at the OS boundary is substituted. Rules must see the
        # real test-net address; an actual test must never dial it.
        def local_only(target, host, port, timeout, forbidden_ports):
            self.dials.append((target['type'], host, port))
            if target['type'] == 'direct' and host in (IP, V6):
                return connect(target, '127.0.0.1', self.echo.server_address[1], timeout, forbidden_ports)
            if target['type'] == 'direct':
                self.assertEqual(host, '127.0.0.1')
            else:
                self.assertEqual((target['host'], target['port']), self.proxy.server_address)
            return connect(target, host, port, timeout, forbidden_ports)
        self.mock = patch.object(relay, 'connect_target', local_only)
        self.mock.start()
        self.addCleanup(self.mock.stop)

    def gate(self, rules, peer_allowed=None, **kwargs):
        upstream = dict(id='loop', name='loop', type='http', host='127.0.0.1', port=self.proxy.server_address[1])
        self.g = TransportGate(dict(proxies=[upstream], rules=rules, default_action='direct'), APP,
                               self.events.append, peer_allowed or (lambda source, dest: True), **kwargs)
        self.port = self.g.start()
        self.addCleanup(self.g.stop)

    def client(self, target=IP, port=443, success=True):
        sock = socket.create_connection(('127.0.0.1', self.port), 3)
        self.addCleanup(sock.close)
        sock.sendall(b'\x05\x01\x00')
        self.assertEqual(exact(sock, 2), b'\x05\x00')
        self.connect_request(sock, target, port, success)
        return sock

    def connect_request(self, sock, target, port, success):
        try:
            addr = ipaddress.ip_address(target)
        except ValueError:
            wire = bytes((3, len(target))) + target.encode('ascii')
        else:
            wire = bytes((1 if addr.version == 4 else 4,)) + addr.packed
        sock.sendall(b'\x05\x01\x00' + wire + struct.pack('!H', port))
        reply = exact(sock, 10)
        self.assertEqual(reply[1] == 0, success, reply)

    def native_auth(self, username, password, ok=True, version=1):
        sock = socket.create_connection(('127.0.0.1', self.port), 3)
        self.addCleanup(sock.close)
        # Offering both methods must not downgrade the native gate to NOAUTH.
        sock.sendall(b'\x05\x02\x00\x02')
        self.assertEqual(exact(sock, 2), b'\x05\x02')
        sock.sendall(bytes((version, len(username))) + username + bytes((len(password),)) + password)
        self.assertEqual(exact(sock, 2), b'\x01\x00' if ok else b'\x01\x01')
        return sock

    def observe(self, status):
        until = time.monotonic() + 2
        while time.monotonic() < until:
            for item in self.events:
                if item['status'] == status:
                    return item
            time.sleep(.01)
        self.fail(f'no {status} event in {self.events}')

    def echo_message(self, sock, payload):
        sock.sendall(payload)
        self.assertEqual(exact(sock, len(payload)), payload)

    def test_same_ip_different_sni_preserves_tls_bytes_and_remote_dns(self):
        self.gate([rule()])
        wire = hello(DOMAIN)
        # A handshake may span TLS records. Application bytes sent in the same
        # write after the hello must remain byte-exact as well.
        split = 37
        fragment = (wire[:3] + struct.pack('!H', split) + wire[5:5 + split] +
                    wire[:3] + struct.pack('!H', len(wire) - 5 - split) + wire[5 + split:])
        with self.client() as a:
            self.echo_message(a, fragment + b'opaque-more-bytes')
        with self.client() as b:
            self.echo_message(b, hello('unrelated.example'))
        self.assertEqual(self.proxy.connects, [f'CONNECT {DOMAIN}:443 HTTP/1.1'])
        self.assertEqual([d[:2] for d in self.dials], [('http', DOMAIN), ('direct', IP)])
        outcomes = [(e['host'], e['action']) for e in self.events if e['status'] == 'connected']
        self.assertEqual(outcomes, [(DOMAIN, 'proxy'), ('unrelated.example', 'direct')])

    def test_ipv6_first_ip_rule_precedes_name_and_server_greeting_works(self):
        self.gate([rule('ip-wins', 'proxy', hosts=['2001:db8::/32']), rule('domain', 'block')])
        self.proxy.greeting = b'greeting'
        with self.client(V6) as sock:
            self.assertEqual(exact(sock, 8), b'greeting')
            self.echo_message(sock, hello(DOMAIN))
        self.assertEqual(self.proxy.connects, [f'CONNECT [{V6}]:443 HTTP/1.1'])
        self.assertEqual(self.observe('connected')['rule'], 'ip-wins')

    def test_server_first_or_late_client_chooses_once_before_forwarding(self):
        self.gate([rule(ports=['2525'])])
        with patch('proxyworkbench.transport_gate._FIRST_BYTE_WAIT', .04):
            self.echo.greeting = b'220 ready\r\n'
            with self.client(port=2525) as sock:
                self.assertEqual(exact(sock, 11), b'220 ready\r\n')
                self.echo_message(sock, b'APP command')
            self.echo.greeting = b''
            self.echo.ready.clear()
            with self.client(port=2525) as late:
                self.assertTrue(self.echo.ready.wait(2))
                opaque = hello(DOMAIN)
                self.echo_message(late, opaque)
        self.assertEqual(bytes(self.echo.received), b'APP command')
        self.assertEqual(bytes(self.proxy.received), opaque)
        self.assertEqual(self.proxy.connects, [f'CONNECT {DOMAIN}:2525 HTTP/1.1'])

    def test_silent_tls_does_not_open_even_a_tentative_ip_connection(self):
        self.gate([rule()])
        with patch('proxyworkbench.transport_gate._HANDSHAKE_TIMEOUT', .2):
            with self.client() as sock:
                self.assertEqual(sock.recv(1), b'')
        self.observe('unidentified')
        self.assertFalse(self.dials)

    def test_block_and_rejected_proxy_never_retry_direct(self):
        self.gate([rule('blocked', 'block', hosts=['forbidden.example']), rule()])
        with self.client() as a:
            a.sendall(hello('forbidden.example'))
            self.assertEqual(a.recv(1), b'')
        self.assertEqual(self.observe('blocked')['rule'], 'blocked')
        self.proxy.reject = True
        with self.client() as b:
            b.sendall(hello(DOMAIN))
            self.assertEqual(b.recv(1), b'')
        self.assertEqual(self.observe('failed')['action'], 'proxy')
        self.assertEqual(self.dials, [('http', DOMAIN, 443)])

    def test_unobservable_clienthello_fails_before_dial(self):
        self.gate([rule()])
        for wire in [with_ech(hello(DOMAIN)), hello(None), b'\x16\x03\x01\xff\xfe']:
            with self.client() as sock:
                sock.sendall(wire)
                self.assertEqual(sock.recv(1), b'')
        self.assertIsNone(self.observe('unidentified')['rule'])
        self.assertFalse(self.dials)

    def test_http_host_never_logs_path_headers_or_payload(self):
        self.gate([rule(ports=['80'])])
        req = (b'GET /private?token=secret-query HTTP/1.1\r\nHost: wanted.example:80\r\n'
               b'Authorization: Bearer secret-header\r\nCookie: other-secret\r\n\r\nsecret-body')
        with self.client(port=80) as sock:
            self.echo_message(sock, req)
        self.assertEqual(self.proxy.connects, [f'CONNECT {DOMAIN}:80 HTTP/1.1'])
        self.observe('closed')
        self.assertEqual(set(self.events[0]), {'connection_id', 'time', 'application', 'host', 'port',
                                              'rule', 'action', 'status'})
        self.assertEqual(self.events[0]['connection_id'], self.events[1]['connection_id'])
        events = json.dumps(self.events)
        for forbidden in ('private', 'token', 'secret', 'Cookie', 'Authorization', 'GET'):
            self.assertNotIn(forbidden, events)

    def test_non_http_payload_and_half_close_work(self):
        self.gate([rule()])
        self.echo.final = b'finished'
        with self.client() as sock:
            self.echo_message(sock, b'\x02\x01opaque data\r\n')
            sock.shutdown(socket.SHUT_WR)
            self.assertEqual(exact(sock, 8), self.echo.final)
        self.assertEqual(self.observe('connected')['host'], IP)
        self.assertEqual(self.dials, [('direct', IP, 443)])

    def test_actual_application_required_and_used_for_every_request(self):
        replies = iter((OTHER, APP, None))
        calls = []
        def owner(addr, port):
            calls.append((addr, port))
            return next(replies)
        self.gate([rule()], resolve_application=owner)
        with self.client() as other:
            self.echo_message(other, hello(DOMAIN))
        with self.client() as selected:
            self.echo_message(selected, hello(DOMAIN))
        self.client(success=False)
        self.assertEqual(self.dials, [('direct', IP, 443), ('http', DOMAIN, 443)])
        self.assertEqual(calls, [(IP, 443)] * 3)
        self.assertEqual([e['application'] for e in self.events if e['status'] == 'connected'], [OTHER, APP])
        self.observe('unidentified')

    def test_foreign_peer_is_refused_before_socks_or_route_selection(self):
        calls = []
        def deny(peer, local):
            calls.append((peer, local))
            return False
        self.gate([rule()], peer_allowed=deny)
        with socket.create_connection(('127.0.0.1', self.port), timeout=2) as s:
            source = s.getsockname()[1]
            try:
                self.assertEqual(s.recv(1), b'')
            except ConnectionResetError:
                pass
        self.assertEqual(calls, [(source, self.port)])
        self.assertEqual(self.dials, [])

    def test_native_source_port_is_authenticated_and_required_for_each_socket(self):
        secret = b'fixture_native_secret'
        calls = []
        def original(addr, port, source):
            calls.append((addr, port, source))
            return APP if source == 51345 else OTHER
        self.gate([rule()], native_password=secret.decode(), resolve_application=original)
        with self.native_auth(b'51345', secret) as sock:
            self.connect_request(sock, IP, 443, True)
            self.echo_message(sock, hello(DOMAIN))
        with self.native_auth(b'51346', secret) as other:
            self.connect_request(other, IP, 443, False)
        with self.native_auth(b'51345', secret) as unbound:
            self.connect_request(unbound, DOMAIN, 443, False)
        self.assertEqual(calls, [(IP, 443, 51345), (IP, 443, 51346)])
        self.assertEqual(self.dials, [('http', DOMAIN, 443)])
        self.assertNotIn('fixture_native_secret', json.dumps(self.events))
        self.assertTrue(all('source_port' not in e and 'username' not in e for e in self.events))

    def test_native_gate_refuses_bad_identity_before_lookup_or_dial(self):
        calls = []
        self.gate([rule()], native_password=b'key', resolve_application=lambda *a: calls.append(a))
        with socket.create_connection(('127.0.0.1', self.port), 2) as s:
            s.sendall(b'\x05\x01\x00')
            self.assertEqual(exact(s, 2), b'\x05\xff')
        for name in (b'0', b'65536', b'', b'0080', b' 80', b'-1', b'1e2', b'\xff'):
            with self.native_auth(name, b'key', ok=False):
                pass
        with self.native_auth(b'65535', b'wrong', ok=False):
            pass
        with self.native_auth(b'65535', b'key', ok=True):
            pass
        self.assertFalse(calls)
        self.assertFalse(self.dials)

    def test_native_gate_still_requires_helper_peer_and_stops_partial_auth(self):
        permitted = [False]
        self.gate([rule()], native_password=b'fixture', peer_allowed=lambda *_: permitted[0],
                  resolve_application=lambda *_: APP)
        with socket.create_connection(('127.0.0.1', self.port), 2) as foreign:
            with contextlib.suppress(ConnectionResetError):
                self.assertEqual(foreign.recv(1), b'')
        permitted[0] = True
        with socket.create_connection(('127.0.0.1', self.port), 2) as s:
            s.sendall(b'\x05\x01\x02')
            self.assertEqual(exact(s, 2), b'\x05\x02')
            s.sendall(b'\x01\x05' + b'1')
            self.g.stop()
            with contextlib.suppress(ConnectionResetError):
                self.assertEqual(s.recv(1), b'')
        self.assertFalse(self.dials)

    def test_stop_waits_for_an_inflight_dial_and_closes_late_socket(self):
        self.gate([rule(hosts=[IP])])
        entered, release, stopped = threading.Event(), threading.Event(), threading.Event()
        with contextlib.ExitStack() as stack:
            outgoing, probe = socket.socketpair()
            stack.enter_context(outgoing)
            stack.enter_context(probe)
            probe.settimeout(2)
            def pending(*_args, **_kwargs):
                entered.set()
                if not release.wait(2):
                    raise TimeoutError()
                return outgoing
            stack.enter_context(patch.object(relay, 'connect_target', pending))
            client = stack.enter_context(socket.create_connection(('127.0.0.1', self.port), 2))
            client.sendall(b'\x05\x01\x00')
            self.assertEqual(exact(client, 2), b'\x05\x00')
            client.sendall(b'\x05\x01\x00\x01' + ipaddress.ip_address(IP).packed + struct.pack('!H', 443))
            self.assertTrue(entered.wait(2))
            def stop():
                self.g.stop()
                stopped.set()
            worker = threading.Thread(target=stop, daemon=True)
            worker.start()
            try:
                with contextlib.suppress(ConnectionResetError):
                    self.assertEqual(client.recv(1), b'')
                self.assertFalse(stopped.is_set())
            finally:
                release.set()
                worker.join(2)
            self.assertTrue(stopped.is_set())
            self.assertEqual(probe.recv(1), b'')
            self.assertFalse(self.events)

    def test_loop_guard_and_outstanding_connections_close_on_stop(self):
        self.gate([rule()], deny_ports=lambda: [self.echo.server_address[1]])
        self.client('127.0.0.1', self.echo.server_address[1], success=False)
        with self.client(DOMAIN) as active:
            self.echo_message(active, b'hello')
            self.assertEqual(self.g.start(), self.port)
            self.g.stop()
            self.assertEqual(active.recv(1), b'')
        self.assertTrue(self.g.start())
        self.g.stop()
