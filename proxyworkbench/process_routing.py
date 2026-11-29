"""Persistent, explicit per-application TCP routing for Windows."""
from __future__ import annotations

from collections import deque
import copy
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import queue
import secrets
import stat
import struct
import subprocess
import sys
import threading

from .app_launch import _external_libraries
from . import capture_windows
from .process_rules import normalize_profile
from .runtime import asset_root, frozen
from .system_proxy import atomic_json, lease_lock

EMPTY = {'proxies': [], 'rules': [], 'default_action': 'direct'}
LIB_HASH = '2d7b0b308f0eff53d3018e0c5098d34a03a4a320e57457f9edad2ef113378737'
RUN_KEY = r'Software\Microsoft\Windows\CurrentVersion\Run'
RUN_NAME = 'FlowDesk Process Routing'
NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
DRIVER_HASH = '8623a9c34531cf73de4286ad518b84af03a331c78959769a1ca38723e3258984'
DRIVER_PRODUCT = '{4EC4289E-7F4B-424C-8EA9-B7AC9850FFBE}'
DRIVER_VERSION = '3.6.2.1'


def _sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def _binary():
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\Microsoft\Windows\CurrentVersion',
                        0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        folder = Path(winreg.QueryValueEx(key, 'ProgramFilesDir')[0])
    return folder / 'FlowDesk' / 'PacketFilter-2.7' / 'FlowDeskBridge.exe'


def _supported():
    return os.name == 'nt' and struct.calcsize('P') == 8 and os.environ.get('PROCESSOR_ARCHITECTURE', '').upper() == 'AMD64'


class _ForeignFilter(ValueError):
    pass


def _system_directory():
    import ctypes
    buf = ctypes.create_unicode_buffer(32768)
    if not 0 < ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf)) < len(buf):
        raise OSError('无法定位 Windows 系统目录')
    return Path(buf.value)


def _driver_file():
    import winreg
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Services\ndisrd')
    except FileNotFoundError:
        return None
    driver = _system_directory() / 'drivers' / 'ndisrd.sys'
    short = r'System32\drivers\ndisrd.sys'
    accepted = {str(driver), '\\??\\' + str(driver), '\\\\?\\' + str(driver), short,
                '%SystemRoot%\\' + short, '\\SystemRoot\\' + short}
    with key:
        try:
            kind, _ = winreg.QueryValueEx(key, 'Type')
            image, image_type = winreg.QueryValueEx(key, 'ImagePath')
        except FileNotFoundError:
            kind, image, image_type = None, None, None
    if (kind != 1 or image_type not in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) or
            not isinstance(image, str) or image.casefold() not in {p.casefold() for p in accepted}):
        raise _ForeignFilter('已有同名驱动的注册路径或驱动类型不同，请先核对其所属软件')
    return driver


@lru_cache(maxsize=32)
def _cached_digest(path, stamp):
    return _sha(path)


def _regular_file(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise _ForeignFilter('组件路径包含链接或特殊文件，请先核对安装目录')
    return info


def _digest(path, verify):
    info = _regular_file(path)
    if verify:
        return _sha(path)
    return _cached_digest(path, (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns))


def _record_file(path):
    if _regular_file(path).st_size > 8192:
        raise ValueError('组件安装记录过大')
    obj = json.loads(path.read_text('utf-8-sig'))
    if not isinstance(obj, dict):
        raise ValueError('组件安装记录格式错误')
    return obj


def _installation(verify=False):
    """Availability, whether our installer can repair it, and a displayable reason."""
    if not _supported():
        return False, False, '进程分流组件需要 Windows x64'
    try:
        exe = _binary()
        driver = _driver_file()
        for directory in (exe.parent.parent, exe.parent):
            if directory.is_symlink() or getattr(directory, 'is_junction', lambda: False)():
                raise _ForeignFilter('组件安装目录是链接，请先核对目录归属')
        if driver is None:
            return False, True, '需要安装 Windows x64 进程分流组件'
        try:
            owner = _record_file(exe.parent.parent / 'packet-filter-owner.json')
        except (OSError, ValueError):
            owner = {}
        if owner.get('product') != DRIVER_PRODUCT or owner.get('version') != DRIVER_VERSION:
            raise _ForeignFilter('本机已有数据包过滤驱动，未找到与它匹配的流向安装记录。请先核对其所属软件。')
        if _digest(driver, verify) != DRIVER_HASH:
            raise _ForeignFilter('Windows 当前驱动与流向安装时验证的签名驱动不一致，请先核对驱动版本')
        record = _record_file(exe.with_name('installed.json'))
        expected = {'source': _digest(asset_root() / 'native' / 'FlowDeskBridge.cs', verify),
                    'bridge': _digest(exe, verify), 'library': LIB_HASH}
        if (any(str(record.get(name)).lower() != digest for name, digest in expected.items())
                or _digest(exe.with_name('socksify.dll'), verify) != LIB_HASH):
            return False, True, '桥接程序或捕获库与当前流向版本不匹配，请重新安装进程分流组件'
    except _ForeignFilter as exc:
        return False, False, str(exc)
    except (OSError, ValueError):
        return False, True, '组件文件或安装记录缺失、无法读取。请重新安装进程分流组件。'
    return True, False, ''


def _require_installation():
    available, _, reason = _installation(verify=True)
    if not available:
        raise ValueError(reason)


def _startup(root, change=None):
    if os.name != 'nt':
        if change:
            raise ValueError('登录启动仅适用于 Windows')
        return False
    import winreg
    exe = Path(sys.executable)
    if not frozen() and exe.with_name('pythonw.exe').exists():
        exe = exe.with_name('pythonw.exe')
    argv = [str(exe)] + ([] if frozen() else [str(asset_root() / 'run.py')])
    argv += ['--process-routing-login', '--no-browser', '--data-root', str(root.resolve())]
    command = subprocess.list2cmdline(argv)
    if change is None:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
                return command == winreg.QueryValueEx(key, RUN_NAME)[0]
        except FileNotFoundError:
            return False
    lock_dir = Path(os.environ['LOCALAPPDATA']) / 'FlowDesk' / 'ProcessRouting'
    # Different project roots share this per-user Run value. Only writes need
    # the interprocess lock; opening the status page creates no registry key.
    with lease_lock(lock_dir / 'login'):
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE) as key:
            try:
                current = winreg.QueryValueEx(key, RUN_NAME)[0]
            except FileNotFoundError:
                current = None
            if current is not None and command != current:
                raise ValueError('同名登录项属于另一个工作台，请先在原工作台关闭登录启动')
            if change and current is None:
                winreg.SetValueEx(key, RUN_NAME, 0, winreg.REG_SZ, command)
            elif not change and current == command:
                winreg.DeleteValue(key, RUN_NAME)
    return change


def _applications(profile):
    selectors = []
    for rule in profile['rules']:
        if rule['enabled'] and rule['action'] != 'direct':
            if not rule['applications'] or '*' in rule['applications']:
                raise ValueError('请为代理或阻止规则指定程序文件名或路径。默认连接保持直连。')
            selectors.extend(rule['applications'])
    if not selectors:
        raise ValueError('请先添加并启用一条指定程序的代理或阻止规则')
    selectors = list(dict.fromkeys(selectors))
    if len(selectors) > 64:
        raise ValueError('同时运行最多支持 64 个程序条件')
    for app in selectors:
        filename = app.rsplit('\\', 1)[-1]
        if (not filename.lower().endswith('.exe') or any(c in filename for c in '*?') or
                app.startswith('\\\\') or filename.casefold() in
                {'flowdeskbridge.exe', 'flowdesk.exe', Path(sys.executable).name.casefold(), 'xray.exe', 'sing-box.exe', 'v2rayn.exe'}):
            raise ValueError('请选择本机目标程序的明确 .exe 文件名。版本目录可以使用 *；工作台与代理核心保留当前连接。')
    return selectors


def _bindings(selectors):
    """Expand directory globs a component at a time, with bounded enumeration."""
    result = {}
    for selector in selectors:
        if not any(c in selector for c in '*?'):
            result.setdefault(selector.casefold(), selector)
            continue
        path = Path(selector)
        parts = path.parts
        wild = next(i for i, part in enumerate(parts) if '*' in part or '?' in part)
        if not path.is_absolute() or wild < 2 or len(parts) - wild > 6:
            raise ValueError('通配符前须有明确的本机安装目录，且目录范围不能过大')
        from fnmatch import fnmatchcase
        dirs = [Path(*parts[:wild])]
        examined = 0
        for part in parts[wild:-1]:
            next_dirs = []
            for parent in dirs:
                if not parent.is_dir() or parent.is_symlink() or getattr(parent, 'is_junction', lambda: False)():
                    continue
                if not any(c in part for c in '*?'):
                    next_dirs.append(parent / part)
                    continue
                with os.scandir(parent) as entries:
                    for entry in entries:
                        examined += 1
                        if examined > 4096:
                            raise ValueError('匹配目录过多，请缩小程序路径')
                        if entry.is_dir(follow_symlinks=False) and fnmatchcase(entry.name.casefold(), part.casefold().replace('[', '[[]')):
                            next_dirs.append(parent / entry.name)
            dirs = next_dirs
        for directory in dirs:
            image = directory / parts[-1]
            if image.is_file() and not image.is_symlink() and not getattr(directory, 'is_junction', lambda: False)():
                result.setdefault(str(image).casefold(), str(image))
    if len(result) > 128:
        raise ValueError('匹配的程序过多，请缩小通配符范围')
    return list(result.values())


_HELPER_MESSAGES = {
    2: '桥接程序未接受程序列表，请检查文件名、路径和所选规则',
    4: '另一个流向实例正在使用进程分流，请先在原工作台停止',
    5: '桥接程序或捕获库初始化失败，请核对组件版本和权限',
    6: '无法确认驱动是否空闲，已取消接管。请检查驱动的运行状态及访问权限。',
    7: '驱动中已有过滤规则，已取消接管。请先核对正在使用这些规则的软件。',
    8: '其他软件正在捕获网络连接，已取消接管。请先核对正在使用驱动的软件。',
    9: '没有可用于进程分流的网卡或监听入口，请检查物理网卡及组件绑定',
}


def _helper_message(code):
    return _HELPER_MESSAGES.get(code, '进程分流组件意外退出，请检查后重新启动')


class _CleanupError(ValueError):
    pass


class NativeCapture:
    def __init__(self, profile, event, control_port):
        self.profile, self.event, self.control_port = profile, event, control_port
        self.child = None
        self.gates = {}
        self.replies = queue.Queue()
        self.closed = threading.Event()
        self.ready = threading.Event()
        self.wake = threading.Event()
        self.lock = threading.RLock()
        self.stop_lock = threading.Lock()
        self.writer = None
        self.error = ''

    def _deny(self):
        with self.lock:
            return {self.control_port, *(port for _, port in self.gates.values())} - {0}

    def _bind(self, app):
        from .transport_gate import TransportGate
        secret = secrets.token_urlsafe(32)
        gate = TransportGate(self.profile, app, self.event,
                             lambda peer, port: self.child is not None and self.child.poll() is None and
                             capture_windows.local_peer_is(self.child.pid, peer, port),
                             deny_ports=self._deny,
                             native_password=secret,
                             resolve_application=lambda host, port, source: capture_windows.original_image(app, host, port, source))
        port = gate.start()
        self.gates[app.casefold()] = (gate, port)
        return {'application': app, 'port': port, 'secret': secret}

    def _read(self, child):
        try:
            for line in child.stdout:
                reply = line.strip()
                if reply in ('READY', 'ADDED'):
                    self.replies.put(reply)
        except (OSError, ValueError):
            pass
        finally:
            self.replies.put('EXIT')
            self.wake.set()

    def _command(self, payload, expect, timeout=12):
        if self.closed.is_set():
            raise ValueError('进程分流启动已取消')
        child = self.child
        def send():
            try:
                child.stdin.write(json.dumps(payload, ensure_ascii=True) + '\n')
                child.stdin.flush()
            except (OSError, ValueError):
                self.replies.put('EXIT')
        # A hung child can stop consuming the pipe. Keep the deadline and stop
        # available even when more than one pipe buffer of selectors is sent.
        self.writer = threading.Thread(target=send, daemon=True)
        self.writer.start()
        try:
            reply = self.replies.get(timeout=timeout)
        except queue.Empty:
            raise ValueError('Windows 分流组件没有在时限内就绪，请检查网卡绑定和驱动状态') from None
        if self.closed.is_set():
            raise ValueError('进程分流启动已取消')
        if reply == expect:
            return
        if reply == 'EXIT':
            try:
                raise ValueError(_helper_message(child.wait(timeout=.5)))
            except subprocess.TimeoutExpired:
                pass
        raise ValueError('桥接程序未确认接管，请核对组件版本及驱动状态')

    def start(self):
        _require_installation()
        self.selectors = _applications(self.profile)
        apps = _bindings(self.selectors)
        if not apps:
            raise ValueError('版本目录中还没有匹配的程序，请检查路径后再启动')
        exe = _binary()
        try:
            with self.lock:
                if self.closed.is_set() or self.child is not None:
                    raise ValueError('进程分流启动已取消或已启动')
                bindings = [self._bind(app) for app in apps]
                env = {k: v for k, v in os.environ.items() if k.upper() in
                       {'SYSTEMROOT','WINDIR','SYSTEMDRIVE','TEMP','TMP','USERPROFILE','LOCALAPPDATA','PROGRAMDATA','PROGRAMFILES'}}
                env['PATH'] = str(_system_directory())
                with _external_libraries():
                    self.child = subprocess.Popen([str(exe)], cwd=str(exe.parent), env=env, stdin=subprocess.PIPE,
                                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                                                  encoding='ascii', creationflags=NO_WINDOW)
                threading.Thread(target=self._read, args=(self.child,), daemon=True).start()
                self._command(bindings, 'READY')
                if self.child.poll() is not None:
                    raise ValueError(_helper_message(self.child.returncode))
                self.ready.set()
                threading.Thread(target=self._watch, daemon=True, name='FlowDesk process routing').start()
        except BaseException:
            self.stop()
            raise

    def _watch(self):
        while not self.closed.is_set():
            channel_closed = self.wake.wait(3)
            try:
                with self.lock:
                    if self.closed.is_set():
                        return
                    code = self.child.poll()
                    if channel_closed or code is not None:
                        raise ValueError(_helper_message(code))
                    for app in _bindings(self.selectors):
                        if app.casefold() not in self.gates:
                            if len(self.gates) >= 128:
                                raise ValueError('程序版本目录变化较多，请重新应用分流规则')
                            self._command(self._bind(app), 'ADDED')
            except (OSError, ValueError) as exc:
                if not self.closed.is_set():
                    self.error = str(exc)
                    try:
                        self.stop()
                    except _CleanupError as cleanup:
                        self.error += '。' + str(cleanup)
                return

    def alive(self):
        child = self.child
        return bool(self.ready.is_set() and not self.closed.is_set() and child and child.poll() is None)

    def needs_stop(self):
        with self.lock:
            return self.closed.is_set() and bool(self.gates or self.child)

    def _close_child(self, child):
        if self.writer is not None:
            self.writer.join(timeout=.15)
        if self.writer is None or not self.writer.is_alive():
            try:
                child.stdin.close()
            except (OSError, ValueError):
                pass
        # EOF is the normal shutdown. If the helper or its pipe is stuck,
        # terminate only this owned child and verify its exit before reuse.
        if child.poll() is None:
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                for signal in (child.terminate, child.kill):
                    try:
                        signal()
                        child.wait(timeout=3)
                        break
                    except (OSError, subprocess.TimeoutExpired):
                        if child.poll() is not None:
                            break
        if child.poll() is None:
            raise _CleanupError('桥接进程尚未退出，请再次点击停止')
        for stream in (child.stdin, child.stdout):
            try:
                stream.close()
            except (OSError, ValueError):
                pass

    def stop(self):
        self.closed.set()
        self.wake.set()
        self.replies.put('STOPPING')
        with self.stop_lock:
            with self.lock:
                child = self.child
                gates = list(self.gates.items())
            errors = []
            if child:
                try:
                    self._close_child(child)
                except (OSError, _CleanupError):
                    errors.append('桥接进程')
                else:
                    with self.lock:
                        self.child = None
            for app, (gate, _) in gates:
                try:
                    gate.stop()
                except Exception:
                    errors.append('本机监听入口')
                else:
                    with self.lock:
                        self.gates.pop(app, None)
            if errors:
                self.error = '停止未完成，请再次点击停止以清理' + '和'.join(dict.fromkeys(errors))
                raise _CleanupError(self.error)


class ProcessRouting:
    def __init__(self, root, control_port=0):
        self.root = Path(root)
        self.control_port = control_port
        self.file = self.root / '.local' / 'process-routing.json'
        self.login_file = self.file.with_name('process-routing-login.json')
        self.lock, self.log_lock = threading.RLock(), threading.Lock()
        self.events = deque(maxlen=500)
        self.connections = {}
        self.active = None
        self.applied = None
        self.message = ''
        self.installer = None
        self.closed = False
        self.generation = None

    def _profile(self):
        if not self.file.exists():
            return copy.deepcopy(EMPTY)
        return normalize_profile(json.loads(self.file.read_text('utf-8-sig')))

    def _record(self, generation, e):
        e = dict(e)
        key = e.get('connection_id')
        with self.log_lock:
            if generation is not self.generation:
                return
            if key:
                if e.get('status') == 'connected':
                    self.connections[key] = e
                else:
                    self.connections.pop(key, None)
            self.events.append(e)

    def state(self):
        with self.lock:
            profile = self._profile()
            available, repairable, reason = _installation()
            code = self.installer.poll() if self.installer is not None else None
            if code is not None:
                if code in (1223, 1602):
                    self.message = '已取消组件安装。需要时可再次点击安装并确认 Windows 管理员提示。'
                elif code == 3010:
                    self.message = '驱动安装需要重启 Windows 后生效'
                elif code or not available:
                    self.message = '组件安装未完成。' + (reason or '请核对 Windows 安装提示。')
                else:
                    self.message = '进程分流组件已安装'
                self.installer = None
            running = self.active is not None and self.active.alive()
            needs_stop = self.active is not None and self.active.needs_stop()
            message = (self.active and self.active.error) or self.message
            if not message:
                if self.active and not running:
                    message = '进程分流组件已退出，请检查后重新启动'
                elif running:
                    message = ('正在运行之前应用的规则，点击应用可切换到已保存的规则' if self.applied != profile
                               else '引擎已启动，可从连接记录查看哪些程序已命中规则')
                else:
                    message = '组件已安装，点击启动以应用规则' if available else reason
            with self.log_lock:
                events = list(reversed(self.events))
                conns = list(self.connections.values()) if running else []
            return {'profile': profile, 'engine': {'available': available, 'running': running,
                    'applied': bool(running and self.applied == profile), 'autostart': _startup(self.root),
                    'needs_stop': needs_stop, 'can_install': repairable and not running and not needs_stop and self.installer is None,
                    'message': message, 'connections': conns, 'name': 'FlowDesk · Windows Packet Filter'}, 'events': events}

    def save(self, profile, expected=None):
        normalized = normalize_profile(profile)
        with self.lock:
            self._check_open()
            self._checked_profile(expected)
            self.file.parent.mkdir(exist_ok=True, parents=True)
            atomic_json(self.file, normalized)
            return self.state()

    def _check_open(self):
        if self.closed:
            raise ValueError('工作台正在关闭，请重新打开后操作')

    def _checked_profile(self, expected):
        profile = self._profile()
        if expected is not None and profile != normalize_profile(expected):
            raise ValueError('保存的规则已被其他窗口更改，请重新载入后操作')
        return profile

    def start(self, expected=None):
        with self.lock:
            self._check_open()
            self._apply(self._checked_profile(expected), remember=_startup(self.root))
            return self.state()

    def _apply(self, profile, remember):
        if self.installer is not None and self.installer.poll() is None:
            raise ValueError('组件正在安装，请等待安装完成后启动')
        if self.active and self.active.alive() and self.applied == profile:
            if remember:
                atomic_json(self.login_file, profile)
            return
        selectors = _applications(profile)
        if not _bindings(selectors):
            raise ValueError('版本目录中还没有匹配的程序，请检查路径后再启动')
        _require_installation()
        previous = self.applied if self.active and self.active.alive() else None
        self._retire()
        try:
            self._activate(profile)
            if remember:
                atomic_json(self.login_file, profile)
        except _CleanupError:
            raise
        except (OSError, ValueError, RuntimeError) as exc:
            self._retire()
            self.message = str(exc)
            if previous is not None:
                try:
                    self._activate(previous)
                except (OSError, ValueError, RuntimeError) as rollback:
                    self.message = '新规则启动失败（' + str(exc) + '），原规则也未恢复（' + str(rollback) + '）'
                else:
                    self.message = '已恢复之前运行的规则。新规则未应用：' + str(exc)
            raise ValueError(self.message) from exc

    def _activate(self, profile):
        rules = {r['id']: r for r in profile['rules']}
        proxies = {p['id']: p['name'] for p in profile['proxies']}
        generation = object()
        def record(event):
            rule_id = event.get('rule')
            rule = rules.get(rule_id, {})
            self._record(generation, {**event, 'rule_id': rule_id, 'rule': rule.get('name'),
                                      'proxy_name': proxies.get(rule.get('proxy_id'))})
        with self.log_lock:
            self.generation = generation
        self.active = NativeCapture(profile, record, self.control_port)
        try:
            self.active.start()
        except BaseException:
            self._retire()
            raise
        self.applied, self.message = profile, ''

    def _retire(self):
        with self.log_lock:
            self.generation = None
            self.connections.clear()
        if self.active is not None:
            self.active.stop()
        self.active, self.applied = None, None

    def stop(self):
        with self.lock:
            self._retire()
            self.message = ''
            return self.state()

    def install(self):
        with self.lock:
            self._check_open()
            if self.active and (self.active.alive() or self.active.needs_stop()):
                raise ValueError('请先停止进程分流后安装组件')
            if self.installer is None or self.installer.poll() is not None:
                available, repairable, reason = _installation(verify=True)
                if available:
                    return self.state()
                if not repairable:
                    raise ValueError(reason)
                shell = _system_directory() / 'WindowsPowerShell/v1.0/powershell.exe'
                script = asset_root() / 'native' / 'install-process-routing.ps1'
                with _external_libraries():
                    self.installer = subprocess.Popen([str(shell), '-NoProfile', '-NonInteractive', '-ExecutionPolicy',
                                                       'RemoteSigned', '-File', str(script)], cwd=str(script.parent),
                                                      creationflags=NO_WINDOW)
                self.message = '安装中，请完成 Windows 的管理员确认后刷新'
            return self.state()

    def autostart(self, enabled, expected=None):
        if type(enabled) is not bool:
            raise ValueError('登录启动选项无效')
        with self.lock:
            self._check_open()
            if enabled:
                profile = self._checked_profile(expected)
                if not (self.active and self.active.alive() and self.applied == profile):
                    raise ValueError('请先成功启动已保存的规则，再开启登录启动')
                atomic_json(self.login_file, profile)
            _startup(self.root, enabled)
            return self.state()

    def close(self):
        with self.lock:
            self.closed = True
            self._retire()

    def resume_login(self):
        with self.lock:
            if not self.closed and _startup(self.root):
                try:
                    profile = normalize_profile(json.loads(self.login_file.read_text('utf-8-sig')))
                    self._apply(profile, remember=False)
                except FileNotFoundError:
                    self.message = '尚未记录通过验证的登录规则，请手动启动一次以确认规则'
                except (ValueError, OSError, RuntimeError) as exc:
                    self.message = '登录启动未完成：' + str(exc)
