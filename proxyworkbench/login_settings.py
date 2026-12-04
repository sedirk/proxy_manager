"""Windows sign-in settings shared by the workbench and the routing engine."""
import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

from . import windows_login
from .runtime import asset_root, frozen
from .system_proxy import atomic_json, lease_lock


def login_command(root, restore_routing):
    exe = Path(sys.executable)
    if not frozen() and exe.with_name('pythonw.exe').exists():
        exe = exe.with_name('pythonw.exe')
    args = [str(exe)] + ([] if frozen() else [str(asset_root() / 'run.py')])
    mode = '--process-routing-login' if restore_routing else '--background-login'
    return subprocess.list2cmdline([*args, mode, '--no-browser', '--data-root', str(root.resolve())])


def record_login(root, status, message):
    try:
        atomic_json(Path(root) / '.local' / 'last-login.json', {
            'time': datetime.datetime.now().astimezone().isoformat(timespec='seconds'),
            'status': status, 'message': message})
    except OSError:
        pass  # A diagnostic write must not prevent the workbench from starting.


class LoginSettings:
    def __init__(self, root):
        self.root = Path(root)
        self.commands = {mode: login_command(self.root, mode == 'routing') for mode in ('app', 'routing')}
        self.lock = threading.RLock()
        self.expires = 0
        self.cached = None
        self.error = None

    def _read(self, fresh=False):
        with self.lock:
            if fresh or time.monotonic() >= self.expires:
                try:
                    self.cached = windows_login.read_entry()
                    self.error = None
                except (OSError, ValueError) as exc:
                    self.error = str(exc)
                self.expires = time.monotonic() + 20
            if self.error is not None:
                raise ValueError(self.error)
            return self.cached

    def routing_enabled(self, fresh=False):
        if os.name != 'nt':
            return False
        command, blocked = self._read(fresh)
        return not blocked and command == self.commands['routing']

    def state(self):
        if os.name != 'nt':
            return dict(enabled=False, available=False, restore_routing=False,
                        message='登录启动适用于 Windows。', last_login=None)
        command, blocked = self._read(fresh=True)
        ours = command in self.commands.values()
        message = self._restriction(command, blocked)
        try:
            last = json.loads((self.root / '.local' / 'last-login.json').read_text('utf-8-sig'))
            if not isinstance(last, dict) or not all(isinstance(last.get(k), str) for k in ('time', 'status', 'message')):
                last = None
        except (OSError, ValueError):
            last = None
        return dict(enabled=ours and not blocked, available=not message, message=message,
                    restore_routing=not blocked and command == self.commands['routing'], last_login=last)

    def _restriction(self, command, blocked):
        if command is not None and command not in self.commands.values():
            return '同名登录项属于另一个工作台，请先在原工作台关闭登录启动。'
        if blocked:
            return 'Windows 已禁用此启动项，请在任务管理器的「启动应用」中启用。'
        return ''

    def set_enabled(self, enabled, *, routing=False):
        if type(enabled) is not bool or os.name != 'nt':
            raise ValueError('Windows 登录启动选项无效')
        lock_dir = Path(os.environ['LOCALAPPDATA']) / 'FlowDesk' / 'ProcessRouting'
        with self.lock, lease_lock(lock_dir / 'login'):
            current, blocked = self._read(fresh=True)
            reason = self._restriction(current, blocked)
            if reason:
                raise ValueError(reason)
            if routing:
                new = self.commands['routing'] if enabled else (self.commands['app'] if current else None)
            elif enabled:
                new = current or self.commands['app']
            else:
                new = None
            self.expires = 0
            windows_login.write_entry(current, new)
