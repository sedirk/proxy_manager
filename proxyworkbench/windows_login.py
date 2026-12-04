"""Read Explorer's current-user login registration through the local WMI provider.

A packaged caller can have a different registry view from Explorer. StdRegProv is
hosted by Windows. Use the caller's explicit SID under HKEY_USERS because HKCU in
that provider can also refer to the provider's own account.
"""
import json
import os
import subprocess

from .app_launch import _external_libraries


_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$request = [Console]::In.ReadToEnd() | ConvertFrom-Json
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$userRoot = [uint32]2147483651 # HKEY_USERS
$run = "$sid\Software\Microsoft\Windows\CurrentVersion\Run"
$approval = "$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
$name = 'FlowDesk Process Routing'

function Invoke-Registry($method, $arguments) {
    $arguments['hDefKey'] = $userRoot
    $r = Invoke-CimMethod -Namespace root/default -ClassName StdRegProv -MethodName $method -Arguments $arguments
    if ($null -eq $r.ReturnValue) { throw 'Registry provider did not return a result' }
    if ($r.ReturnValue -eq 2 -and $method -eq 'EnumValues') { return $null }
    if ($r.ReturnValue -ne 0) { throw "StdRegProv $method returned $($r.ReturnValue)" }
    return $r
}
function Read-Value($key, $type, $method) {
    # A failed typed read cannot reliably distinguish a missing value from a
    # conflicting type. Only issue that read after checking the actual type.
    $names = Invoke-Registry 'EnumValues' @{sSubKeyName=$key}
    if ($null -eq $names) { return $null }
    for ($i=0; $i -lt $names.sNames.Count; $i++) {
        if ($names.sNames[$i] -ieq $name) {
            if ($names.Types[$i] -ne $type) { throw 'Unexpected registry value type' }
            return Invoke-Registry $method @{sSubKeyName=$key; sValueName=$name}
        }
    }
    return $null
}
function Read-State {
    $entry = Read-Value $run 1 'GetStringValue'
    $approved = Read-Value $approval 3 'GetBinaryValue'
    $blocked = $false
    if ($null -ne $approved) {
        if ($approved.uValue.Length -lt 4) { throw 'Invalid StartupApproved value' }
        $flag = [BitConverter]::ToUInt32([byte[]]$approved.uValue, 0)
        if ($flag -in 3,7) { $blocked = $true }
        elseif ($flag -notin 2,6) { throw "Unrecognized StartupApproved state $flag" }
    }
    if ($null -ne $entry -and $null -eq $entry.sValue) { throw 'Cannot read Run command' }
    return @{command=$entry.sValue; blocked=$blocked}
}
try {
    $state = Read-State
    if ($request.write) {
        if (-not [object]::Equals($state.command, $request.expected)) { throw 'REGISTRATION_CHANGED' }
        if ($state.blocked -and $null -ne $request.command) { throw 'DISABLED_BY_WINDOWS' }
        if (-not [object]::Equals($state.command, $request.command)) {
            if ($null -eq $request.command) {
                $null = Invoke-Registry 'DeleteValue' @{sSubKeyName=$run; sValueName=$name}
            } else {
                $null = Invoke-Registry 'CreateKey' @{sSubKeyName=$run}
                $null = Invoke-Registry 'SetStringValue' @{sSubKeyName=$run; sValueName=$name; sValue=$request.command}
            }
        }
        $state = Read-State
        if (-not [object]::Equals($state.command, $request.command)) { throw 'REGISTRATION_NOT_VERIFIED' }
        if ($state.blocked -and $null -ne $request.command) { throw 'DISABLED_BY_WINDOWS' }
    }
    $state | ConvertTo-Json -Compress
} catch {
    @{error=$_.Exception.Message} | ConvertTo-Json -Compress
}
"""

_MESSAGES = {
    'REGISTRATION_CHANGED': '登录项已被其他窗口或安装更改，请刷新后重试',
    'REGISTRATION_NOT_VERIFIED': 'Windows 回读的登录项与保存内容不一致，请刷新检查',
    'DISABLED_BY_WINDOWS': 'Windows 已禁用此启动项，请到任务管理器的「启动应用」启用',
    'Unexpected registry value type': 'Windows 中的同名启动项或批准记录类型不符，请先核对归属',
}


def _exchange(request):
    if os.name != 'nt':
        raise ValueError('登录启动仅适用于 Windows')
    from .process_routing import _system_directory
    system = _system_directory()
    shell = system / 'WindowsPowerShell/v1.0/powershell.exe'
    env = {k: v for k, v in os.environ.items() if k.upper() in {
        'SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP', 'USERPROFILE', 'LOCALAPPDATA', 'APPDATA', 'PROGRAMDATA'}}
    env.update(PATH=str(system), PSModulePath=str(shell.parent / 'Modules'))
    try:
        with _external_libraries():
            child = subprocess.Popen(
                [str(shell), '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', _SCRIPT],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                cwd=str(system), env=env, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        try:
            data, _ = child.communicate(json.dumps(request).encode('ascii'), timeout=15)
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate()
            raise ValueError('Windows 登录项服务响应超时，请刷新检查当前状态') from None
    except OSError as exc:
        raise ValueError(f'无法访问 Windows 登录项服务：{exc}') from exc
    if child.returncode:
        raise ValueError(f'Windows 登录项查询程序退出，代码 {child.returncode}')
    try:
        state = json.loads(data.decode('utf-8-sig'))
    except (UnicodeError, ValueError) as exc:
        raise ValueError('Windows 登录项服务返回了无效结果') from exc
    if not isinstance(state, dict):
        raise ValueError('Windows 登录项服务返回了无效状态')
    if 'error' in state:
        message = str(state['error'])
        raise ValueError(_MESSAGES.get(message, f'Windows 登录项操作失败：{message[:300]}'))
    if ('command' not in state or (state['command'] is not None and not isinstance(state['command'], str))
            or type(state.get('blocked')) is not bool):
        raise ValueError('Windows 登录项服务返回了不完整的状态')
    return state['command'], state['blocked']


def read_entry() -> tuple[str | None, bool]:
    return _exchange({'write': False})


def write_entry(expected: str | None, new_command: str | None) -> None:
    # The caller holds the per-user interprocess lock across the ownership
    # check and this compare/write/readback (including across different roots).
    if new_command is not None and len(new_command.encode('utf-16-le')) > 260 * 2:
        raise ValueError('Windows 登录命令超过 260 字符，请缩短 FlowDesk 安装或数据目录路径')
    _exchange({'write': True, 'expected': expected, 'command': new_command})
