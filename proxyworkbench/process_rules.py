"""Ordered Windows process routing rules and an all-or-nothing Proxifier importer.

These functions do not resolve hostnames, open files, or change the network.
An empty criterion list explicitly means any. All three criteria must match.
"""
from __future__ import annotations

from fnmatch import fnmatchcase
import ipaddress
import os
import re
import unicodedata
import xml.etree.ElementTree as ET

from .policy import ID, normalize_host


def _text(value, maximum=253):
    if (not isinstance(value, str) or not value.strip() or len(value) > maximum or
            any(unicodedata.category(c) in ('Cc', 'Cf', 'Cs') for c in value)):
        raise ValueError('文字为空、过长或含有控制字符')
    return value.strip()


def _identifier(value):
    if not isinstance(value, str) or not ID.fullmatch(value) or value in ('.', '..'):
        raise ValueError('标识须由 1–64 个英文字母、数字、点、减号或下划线组成')
    return value


def _fields(obj, required, optional=()):
    if not isinstance(obj, dict) or not set(required) <= obj.keys() <= set(required).union(optional):
        raise ValueError('缺少必填字段或包含不支持的字段')


def _list(value, maximum):
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError('列表格式或数量超出支持范围')
    return value


def _port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError('端口须是 1–65535 的整数')
    return value


def _port_range(value):
    match = re.fullmatch(r'([0-9]{1,5})(?:\s*-\s*([0-9]{1,5}))?', _text(value, 24))
    if not match:
        raise ValueError('端口条件须是单个端口或起止端口，如 8000-8010')
    start = _port(int(match[1]))
    end = _port(int(match[2])) if match[2] else start
    if end < start:
        raise ValueError('端口范围的起点大于终点')
    return str(start) if start == end else f'{start}-{end}'


def _application(value, *, pattern=True):
    path = _text(value, 1024).replace('/', '\\')
    if re.match(r'^pid\s*=', path, re.IGNORECASE):
        raise ValueError('按临时进程号设置的规则不能迁移，请选择程序路径')
    if path.startswith(('\\\\?\\', '\\\\.\\')) or any(c in path for c in '<>"|%;'):
        raise ValueError('程序条件须为 Windows 文件名或绝对路径')
    if not pattern and ('*' in path or '?' in path):
        raise ValueError('待检查程序不能含有通配符')
    if path.startswith('\\\\'):
        parts = path[2:].split('\\')
        if len(parts) < 3 or any('*' in p or '?' in p for p in parts[:2]):
            raise ValueError('UNC 程序路径须含明确的计算机名和共享名')
    elif re.match(r'^[A-Za-z]:\\', path):
        parts = path[3:].split('\\')
    elif '\\' in path:
        raise ValueError('含目录的程序条件须使用完整路径')
    else:
        parts = [path]
    if any(not p or ':' in p or p.endswith(('.', ' ')) for p in parts):
        raise ValueError('程序条件含空目录、相对目录或无效文件名')
    return path


def _host(value):
    # Winsock also recognizes historical octal, hex, single-integer and short
    # IPv4 spellings. Treating these as DNS here could bypass loopback rules.
    try:
        value = _text(value)
        if value.endswith('..'):
            raise ValueError()
        if value.startswith('['):
            if not value.endswith(']'):
                raise ValueError()
            ipaddress.IPv6Address(value[1:-1])
        host = normalize_host(value)
    except (ValueError, UnicodeError):
        raise ValueError('请输入有效的 DNS 名称或标准 IPv4 / IPv6 地址') from None
    if re.fullmatch(r'(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}', host):
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            raise ValueError('IPv4 地址须使用标准点分十进制格式') from None
    return host


def _ip_range(value):
    if '-' not in value:
        return None
    left, right = value.split('-', 1)
    try:
        start = ipaddress.ip_address(left.strip())
        end = ipaddress.ip_address(right.strip())
    except ValueError:
        if (re.fullmatch(r'[0-9:.a-fA-F\s]+', left) and re.fullmatch(r'[0-9:.a-fA-F\s]+', right)
                and (':' in left or left.count('.') == 3)):
            raise ValueError('IP 起止地址无效') from None
        return None
    if start.version != end.version or start > end:
        raise ValueError('IP 范围须使用同一地址族，起点不得大于终点')
    return start, end


def _host_pattern(value):
    value = _text(value)
    if value.lower() == '%computername%':
        return '%ComputerName%'
    if '%' in value:
        raise ValueError('不支持此主机变量或 IPv6 区域标识')
    if '/' in value:
        try:
            return str(ipaddress.ip_network(value, strict=True))
        except ValueError:
            raise ValueError('请输入标准 CIDR 网络地址和掩码长度') from None
    bounds = _ip_range(value)
    if bounds:
        return f'{bounds[0]}-{bounds[1]}'
    if '*' not in value and '?' not in value:
        return _host(value)
    if value == '*':
        return value
    labels = value.removesuffix('.').lower().split('.')
    if all(re.fullmatch(r'[0-9*?]+', label) for label in labels):
        raise ValueError('IP 网段请使用 CIDR 或起止地址')
    result = []
    for label in labels:
        if '*' in label or '?' in label:
            if not re.fullmatch(r'[a-z0-9*?](?:[a-z0-9*?-]{0,61}[a-z0-9*?])?', label):
                raise ValueError('域名通配部分只接受字母、数字、减号、* 和 ?')
            result.append(label)
        else:
            # Check a single label in DNS context, including numeric labels.
            result.append(_host(label + '.example').removesuffix('.example'))
    canonical = '.'.join(result)
    if len(canonical) > 253:
        raise ValueError('域名通配条件过长')
    return canonical


def _criteria(value, normalizer):
    result = list(dict.fromkeys(normalizer(item) for item in _list(value, 128)))
    if '*' in result and len(result) != 1:
        raise ValueError('“任意”不能和更具体的条件混用')
    return result


def normalize_profile(obj):
    """Return a canonical, independent profile; reject unknown rule fields."""
    _fields(obj, ('proxies', 'rules', 'default_action'))
    if obj['default_action'] != 'direct':
        raise ValueError('本机未命中规则的连接须沿用原连接方式')
    proxies, rules = [], []
    proxy_ids, rule_ids = set(), set()
    for proxy in _list(obj['proxies'], 128):
        _fields(proxy, ('id', 'name', 'type', 'host', 'port'))
        ident = _identifier(proxy['id'])
        if ident in proxy_ids or proxy['type'] not in ('http', 'socks5'):
            raise ValueError('代理标识重复或协议不受支持')
        proxies.append(dict(id=ident, name=_text(proxy['name'], 120), type=proxy['type'],
                            host=_host(proxy['host']), port=_port(proxy['port'])))
        proxy_ids.add(ident)
    for rule in _list(obj['rules'], 512):
        _fields(rule, ('id', 'name', 'enabled', 'action', 'applications', 'hosts', 'ports'), ('proxy_id',))
        ident = _identifier(rule['id'])
        if ident in rule_ids or type(rule['enabled']) is not bool:
            raise ValueError('规则标识重复或启用状态无效')
        action = rule['action']
        if action not in ('direct', 'block', 'proxy'):
            raise ValueError('规则动作须为直连、阻止或代理')
        item = dict(id=ident, name=_text(rule['name'], 120), enabled=rule['enabled'], action=action,
                    applications=_criteria(rule['applications'], _application),
                    hosts=_criteria(rule['hosts'], _host_pattern), ports=_criteria(rule['ports'], _port_range))
        if action == 'proxy':
            proxy_id = _identifier(rule.get('proxy_id'))
            if proxy_id not in proxy_ids:
                raise ValueError('规则引用的代理不存在')
            item['proxy_id'] = proxy_id
        elif 'proxy_id' in rule:
            raise ValueError('仅代理规则可以选择代理入口')
        rules.append(item)
        rule_ids.add(ident)
    return {'proxies': proxies, 'rules': rules, 'default_action': 'direct'}


def _glob(value, mask):
    # PPX supports only * and ?. Square brackets in Windows filenames are literal.
    return fnmatchcase(value.lower(), mask.lower().replace('[', '[[]'))


def _matches_application(path, mask):
    if '\\' not in mask:
        return _glob(path.rsplit('\\', 1)[-1], mask)
    parts, patterns = path.split('\\'), mask.split('\\')
    return len(parts) == len(patterns) and all(_glob(p, m) for p, m in zip(parts, patterns))


def matches_application(path, mask):
    """Check native process attribution without treating an unknown path as a match."""
    try:
        return _matches_application(_application(path, pattern=False), _application(mask))
    except ValueError:
        return False


def _matches_host(host, address, pattern, computer):
    if pattern == '*':
        return True
    if pattern == '%ComputerName%':
        return host == computer
    if '/' in pattern:
        return address is not None and address in ipaddress.ip_network(pattern)
    bounds = _ip_range(pattern)
    if bounds:
        return address is not None and address.version == bounds[0].version and bounds[0] <= address <= bounds[1]
    if '*' in pattern or '?' in pattern:
        return address is None and _glob(host, pattern)
    return host == pattern


def _matches_port(port, condition):
    left, _, right = condition.partition('-')
    return int(left) <= port <= int(right or left)


def _address(host):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _local_host(host, address, computer):
    if address is None:
        return host == computer or host == 'localhost' or host.endswith('.localhost')
    effective = getattr(address, 'ipv4_mapped', None) or address
    return effective.is_loopback or effective.is_unspecified


def _eligible_rules(profile, application, port):
    for rule in profile['rules']:
        if not rule['enabled']:
            continue
        if rule['applications'] and not any(_matches_application(application, mask) for mask in rule['applications']):
            continue
        if not rule['ports'] or any(_matches_port(port, condition) for condition in rule['ports']):
            yield rule


def _accepts_host(rule, host, address, computer):
    return not rule['hosts'] or any(_matches_host(host, address, mask, computer) for mask in rule['hosts'])


def match_rule(profile, application, host, port):
    """Match an observed TCP target against a *normalized* profile, without DNS.

    None means direct. Loopback and the local computer name always stay direct;
    a matching explicit direct rule can still be reported by name.
    """
    application, host, port = _application(application, pattern=False), _host(host), _port(port)
    address = _address(host)
    computer = os.environ.get('COMPUTERNAME', '').lower()
    local = _local_host(host, address, computer)
    for rule in _eligible_rules(profile, application, port):
        if local and rule['action'] != 'direct':
            continue
        if _accepts_host(rule, host, address, computer):
            return rule
    return None


def _transport_address(value):
    parsed = _address(_host(value))
    if parsed is None:
        raise ValueError('透明连接须提供原始目的 IP 地址')
    return parsed


def _remote_name_pattern(mask, computer):
    return (mask not in ('*', '%ComputerName%') and '/' not in mask and _ip_range(mask) is None
            and _address(mask) is None and not _local_host(mask, None, computer))


def may_need_domain(profile, application, address, port):
    """Does a possible hostname match precede the first definitive IP/any rule?"""
    original = _transport_address(address)
    host = str(original)
    computer = os.environ.get('COMPUTERNAME', '').lower()
    if _local_host(host, original, computer):
        return False
    for rule in _eligible_rules(profile, _application(application, pattern=False), _port(port)):
        if _accepts_host(rule, host, original, computer):
            return False
        if any(_remote_name_pattern(mask, computer) for mask in rule['hosts']):
            return True
    return False


def match_transport(profile, application, address, port, observed_host=None):
    """Return (matched rule or None, dial host) with IP and observed name in original rule order.

    Only a proxy rule matched exclusively by name dials that name. Direct, IP
    and any-host routes retain the original IP. Unusable name evidence is ignored.
    """
    original = _transport_address(address)
    host = str(original)
    computer = os.environ.get('COMPUTERNAME', '').lower()
    local = _local_host(host, original, computer)
    name = None
    if observed_host is not None and not local:
        try:
            candidate = _host(observed_host)
        except ValueError:
            pass
        else:
            if _address(candidate) is None and not _local_host(candidate, None, computer):
                name = candidate
    for rule in _eligible_rules(profile, _application(application, pattern=False), _port(port)):
        if local and rule['action'] != 'direct':
            continue
        if _accepts_host(rule, host, original, computer):
            return rule, host
        if name is not None and _accepts_host(rule, name, None, computer):
            return rule, name if rule['action'] == 'proxy' else host
    return None, host


def _xml_children(element, names, attributes=(), repeat=None):
    if (set(element.attrib) - set(attributes) or (element.text or '').strip()
            or any((child.tail or '').strip() for child in element)):
        raise ValueError('配置含未支持的属性或内容')
    children = {}
    for child in element:
        if child.tag not in names:
            raise ValueError('配置含未支持的选项或匹配条件')
        if child.tag == repeat:
            children.setdefault(repeat, []).append(child)
        elif child.tag in children:
            raise ValueError('同一设置出现多次，无法确定其生效值')
        else:
            children[child.tag] = child
    return children


def _leaf(element, attributes=()):
    if len(element) or set(element.attrib) - set(attributes):
        raise ValueError('设置中含不支持的子项或属性')
    return (element.text or '').strip()


def _empty_setting(element, *allowed_attributes):
    if element is None or element.attrib not in allowed_attributes or len(element) or (element.text or '').strip():
        raise ValueError('当前选项不受支持')


def _check_options(element):
    # Without an explicit DNS mode, Proxifier automatically selects remote
    # name resolution when local resolution fails. That behavior cannot be migrated.
    if element is None:
        raise ValueError('PPX 未明确使用本机 DNS，无法核对其自动或远程解析行为')
    off = ({'enabled': 'false'},)
    options = {
        'HandleDirectConnections': off, 'ProcessServices': off, 'ProcessOtherUsers': off,
        'LeakPreventionMode': off, 'HttpProxiesSupport': off,
        'ConnectionLoopDetection': ({'enabled': 'true'}, {'enabled': 'true', 'resolve': 'true'}),
        'Udp': ({'mode': 'mode_bypass'},),
        # This controls storage of credentials. All credential fields are separately refused.
        'Encryption': ({'mode': 'basic'},),
    }
    children = _xml_children(element, {'Resolve', *options})
    resolve = children.pop('Resolve', None)
    if resolve is None:
        raise ValueError('PPX 缺少 DNS 模式，无法核对其解析行为')
    try:
        mode = _xml_children(resolve, ('AutoModeDetection', 'ViaProxy', 'BlockNonATypes', 'ExclusionList', 'DnsUdpMode'))
        for key in ('AutoModeDetection', 'ViaProxy'):
            _empty_setting(mode.get(key), *off)
        if 'BlockNonATypes' in mode:
            _empty_setting(mode['BlockNonATypes'], *off)
        if 'ExclusionList' in mode:
            _empty_setting(mode['ExclusionList'], {'OnlyFromListMode': 'false'})
        if 'DnsUdpMode' in mode and _leaf(mode['DnsUdpMode']) != '0':
            raise ValueError()
    except ValueError:
        raise ValueError('无法迁移自动 DNS、远程 DNS 或其附加设置') from None
    for key, item in children.items():
        try:
            _empty_setting(item, *options[key])
        except ValueError:
            raise ValueError(f'无法迁移 Proxifier 的 {key} 选项，请核对原配置') from None


def _proxy_xml(element):
    fields = _xml_children(element, ('Name', 'Address', 'Port', 'Options', 'Authentication'), ('id', 'type'))
    auth = fields.get('Authentication')
    if auth is not None:
        try:
            _empty_setting(auth, {'enabled': 'false'})
        except ValueError:
            raise ValueError('不支持含身份验证或已保存凭据的代理') from None
    if 'Options' in fields and _leaf(fields['Options']) != '0':
        raise ValueError('不支持该代理的高级选项')
    kind = {'HTTPS': 'http', 'SOCKS5': 'socks5'}.get(element.get('type'))
    if kind is None:
        # Proxifier HTTPS means HTTP CONNECT; HTTP is a different non-tunnelling mode.
        raise ValueError('支持无认证 HTTPS（HTTP CONNECT）及 SOCKS5 代理')
    if 'Address' not in fields or 'Port' not in fields:
        raise ValueError('代理缺少地址或端口')
    host = _host(_leaf(fields['Address']))
    port = _leaf(fields['Port'])
    if not re.fullmatch(r'[0-9]{1,5}', port):
        raise ValueError('代理端口格式无效')
    port = _port(int(port))
    display = f'[{host}]:{port}' if ':' in host else f'{host}:{port}'
    return dict(id=_identifier(element.get('id')), type=kind, host=host, port=port,
                name=_leaf(fields['Name']) if 'Name' in fields else display)


def _ppx_values(element):
    if element is None:
        return []
    value = _leaf(element)
    if not value:
        return []
    items = []
    for item in value.removesuffix(';').split(';'):
        item = item.strip()
        if item.startswith('"') and item.endswith('"'):
            item = item[1:-1]
        if not item or '"' in item:
            raise ValueError('分号列表含空值或未配对的引号')
        items.append(item)
    return items


def _rule_xml(element, index):
    fields = _xml_children(element, ('Name', 'Applications', 'Targets', 'Ports', 'Action'), ('enabled',))
    if 'Name' not in fields or 'Action' not in fields or element.get('enabled') not in ('true', 'false'):
        raise ValueError('规则缺少名称、动作或明确的启用状态')
    action_el = fields['Action']
    action = {'Direct': 'direct', 'Block': 'block', 'Proxy': 'proxy'}.get(action_el.get('type'))
    ref = _leaf(action_el, ('type',))
    if action is None or (action != 'proxy' and ref):
        raise ValueError('规则引用了不支持的动作或代理链')
    rule = dict(id=f'rule-{index}', name=_leaf(fields['Name']), enabled=element.get('enabled') == 'true',
                action=action, applications=_ppx_values(fields.get('Applications')),
                hosts=_ppx_values(fields.get('Targets')), ports=_ppx_values(fields.get('Ports')))
    if action == 'proxy':
        rule['proxy_id'] = _identifier(ref)
    return rule


_LOCAL_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    '127.0.0.0/8', '0.0.0.0/32', '::1/128', '::/128', '::ffff:7f00:0/104', '::ffff:0:0/128'))


def _may_include_local(mask, computer):
    if mask in ('*', '%ComputerName%'):
        return True
    bounds = _ip_range(mask)
    if '/' in mask:
        network = ipaddress.ip_network(mask)
        bounds = network.network_address, network.broadcast_address
    if bounds:
        start, end = bounds
        return any(n.version == start.version and n.network_address <= end and start <= n.broadcast_address
                   for n in _LOCAL_NETWORKS)
    if '*' in mask or '?' in mask:
        # A wildcard hostname can only end with .localhost if its literal
        # suffix is compatible with that ending. Reject ambiguous imports.
        suffix = re.split(r'[*?]', mask)[-1]
        return (_glob('localhost', mask) or (computer and _glob(computer, mask)) or
                suffix.endswith('.localhost') or '.localhost'.endswith(suffix))
    return _local_host(mask, _address(mask), computer)


def _includes_criteria(guard, requests):
    return not guard or '*' in guard or bool(requests and set(requests) <= set(guard))


def _check_local_migration(rules):
    # Only prove exemptions that can be established without resolving names
    # or enumerating other users' processes. Never silently relax a block.
    direct = []
    computer = os.environ.get('COMPUTERNAME', '').lower()
    for index, rule in enumerate(rules, 1):
        if not rule['enabled']:
            continue
        if rule['action'] == 'direct':
            direct.append(rule)
            continue
        for mask in rule['hosts'] or ['*']:
            if not _may_include_local(mask, computer):
                continue
            covered = any(_includes_criteria(g['applications'], rule['applications']) and
                          _includes_criteria(g['ports'], rule['ports']) and
                          _includes_criteria(g['hosts'], [mask]) for g in direct)
            if not covered:
                raise ValueError(f'第 {index} 条规则可能代理或阻止本机地址；工作台始终直连本机，无法确认等效迁移')


def import_ppx(text):
    """Read Windows v4 XML supplied by the caller; never return a partial profile or echo input in errors."""
    try:
        if not isinstance(text, str) or not 1 <= len(text) <= 524288:
            raise ValueError('请选择不超过 512 Ki 字符的 PPX 文本')
        if re.search(r'<!\s*(?:DOCTYPE|ENTITY)\b|\x00', text, re.IGNORECASE):
            raise ValueError('不接受 DTD、实体声明或无效的 XML 编码')
        try:
            root = ET.fromstring(text)
        except (ET.ParseError, UnicodeError, ValueError, LookupError):
            raise ValueError('PPX 的 XML 格式或编码无效') from None
        if (root.tag != 'ProxifierProfile' or root.get('platform') != 'Windows' or
                root.get('version') not in ('101', '102') or not re.fullmatch(r'4[0-9]{2}', root.get('product_minver', '400'))):
            raise ValueError('请选择受支持的 Proxifier Windows v4 配置（格式 101 或 102）')
        main = _xml_children(root, ('Options', 'ProxyList', 'ChainList', 'RuleList'),
                             ('version', 'platform', 'product_id', 'product_minver'))
        _check_options(main.get('Options'))
        chains = main.get('ChainList')
        if chains is not None and (len(chains) or _leaf(chains)):
            raise ValueError('配置包含代理链，无法完整迁移')
        proxies = []
        if 'ProxyList' in main:
            for index, element in enumerate(_xml_children(main['ProxyList'], ('Proxy',), repeat='Proxy').get('Proxy', []), 1):
                try:
                    proxies.append(_proxy_xml(element))
                except ValueError as error:
                    raise ValueError(f'第 {index} 个代理：{error}') from None
        if 'RuleList' not in main:
            raise ValueError('PPX 缺少规则列表')
        rules = []
        elements = _xml_children(main['RuleList'], ('Rule',), repeat='Rule').get('Rule', [])
        for index, element in enumerate(elements, 1):
            try:
                rules.append(_rule_xml(element, index))
            except ValueError as error:
                raise ValueError(f'第 {index} 条规则：{error}') from None
        if not rules:
            raise ValueError('PPX 缺少默认规则')
        fallback = rules.pop()
        if (not fallback['enabled'] or fallback['action'] != 'direct' or
                any(fallback[key] for key in ('applications', 'hosts', 'ports'))):
            raise ValueError('PPX 的最后一条规则须是已启用的默认直连规则')
        profile = normalize_profile({'proxies': proxies, 'rules': rules, 'default_action': 'direct'})
        _check_local_migration(profile['rules'])
        warnings = []
        if any('\\' in mask and ('*' in mask or '?' in mask) for rule in rules for mask in rule['applications']):
            warnings.append('路径通配符只匹配同一层目录；请在规则测试中核对程序路径。')
        return {'profile': profile, 'warnings': warnings, 'complete': True}
    except ValueError as error:
        return {'profile': None, 'warnings': [str(error)], 'complete': False}
