import copy
import json
import os
import unittest
from unittest.mock import patch

from proxyworkbench.process_rules import (
    import_ppx, match_rule, match_transport, matches_application, may_need_domain, normalize_profile,
)


# Synthetic Windows profile. This test never opens an installed application's configuration.
PPX = r'''<?xml version="1.0" encoding="UTF-8"?>
<ProxifierProfile version="101" platform="Windows" product_id="0" product_minver="400">
  <Options>
    <Resolve><AutoModeDetection enabled="false"/><ViaProxy enabled="false"/></Resolve>
    <HandleDirectConnections enabled="false"/><ConnectionLoopDetection enabled="true"/>
    <ProcessServices enabled="false"/><ProcessOtherUsers enabled="false"/>
  </Options>
  <ProxyList><Proxy id="100" type="HTTPS"><Address>127.0.0.1</Address><Port>11080</Port><Options>0</Options></Proxy></ProxyList>
  <ChainList/>
  <RuleList>
    <Rule enabled="true"><Name>Localhost</Name><Targets>localhost; 127.0.0.1; ::1; %ComputerName%</Targets><Action type="Direct"/></Rule>
    <Rule enabled="true"><Name>Cloud agent</Name><Applications>"C:\Flow Apps\bin\*\agent.exe"</Applications><Targets>api.example.com</Targets><Ports>443</Ports><Action type="Proxy">100</Action></Rule>
    <Rule enabled="true"><Name>Default</Name><Action type="Direct"/></Rule>
  </RuleList>
</ProxifierProfile>'''
EXE = r'C:\Flow Apps\bin\build-2\agent.exe'


def rule(action='proxy', **criteria):
    item = dict(id='first', name='First rule', enabled=True, action=action,
                applications=[], hosts=[], ports=[])
    if action == 'proxy':
        item['proxy_id'] = 'p'
    item.update(criteria)
    return item


def profile(*rules):
    return dict(proxies=[dict(id='p', name='Proxy', type='socks5', host='[::1]', port=1080)],
                rules=list(rules), default_action='direct')


class RuleTests(unittest.TestCase):
    def test_first_enabled_match_with_three_criteria_and_default(self):
        app = 'editor*.exe'
        p = normalize_profile(profile(rule(hosts=['api.example'], ports=['443'], applications=[app]),
                                      rule('block', id='deny', hosts=['*.example'], ports=['440-445'])))
        cases = [('Editor[1].EXE', 'API.Example.', 443, 'first'),
                 ('other.exe', 'api.example', 443, 'deny'), ('Editor.exe', 'api.example', 440, 'deny'),
                 ('Editor.exe', 'api.example', 446, None), ('Editor.exe', 'example', 443, None),
                 ('Editor.exe', '203.0.113.42', 443, None)]
        with patch('socket.getaddrinfo', side_effect=AssertionError('unexpected DNS query')):
            for application, host, port, expected in cases:
                result = match_rule(p, application, host, port)
                self.assertEqual(result and result['id'], expected)
        p['rules'][0]['enabled'] = False
        self.assertEqual(match_rule(p, 'editor.exe', 'api.example', 443)['id'], 'deny')

    def test_wildcard_path_treats_brackets_literally_and_does_not_expand_scope(self):
        p = normalize_profile(profile(rule(applications=[r'D:\Tool [v2]\*\client?.exe'])))
        self.assertIsNotNone(match_rule(p, 'd:/tool [V2]/102/clientA.exe', 'example.com', 443))
        for app in (r'D:\Tool v\102\clientA.exe', r'D:\Tool [v2]\clientA.exe',
                    r'D:\Tool [v2]\x\y\clientA.exe', 'clientA.exe', r'C:\Tool [v2]\102\clientA.exe'):
            self.assertIsNone(match_rule(p, app, 'example.com', 443))
        self.assertTrue(matches_application(EXE, r'C:\Flow Apps\bin\*\agent.exe'))
        self.assertFalse(matches_application(None, '*'))
        self.assertFalse(matches_application(r'bin\agent.exe', 'agent.exe'))

    def test_original_ip_and_independently_observed_domain_share_one_rule_order(self):
        by_name = rule(hosts=['*.example'], applications=['agent.exe'], ports=['443'])
        by_ip = rule('block', id='ip', hosts=['203.0.113.0/24'])
        ip = '203.0.113.18'
        for rules, expected, needs_name, dial in (
                ((by_name, by_ip), 'first', True, 'api.example'),
                ((by_ip, by_name), 'ip', False, ip),
                (({**by_name, 'enabled': False}, by_ip), 'ip', False, ip),
                (({**by_name, 'ports': ['80']}, by_ip), 'ip', False, ip),
                (({**by_name, 'applications': ['other.exe']}, by_ip), 'ip', False, ip),
                (({**by_name, 'hosts': ['*.example', ip]}, by_ip), 'first', False, ip),
                ((rule('direct', hosts=['*.example']), by_ip), 'first', True, ip),
                ((rule(id='any', hosts=[]), by_name), 'any', False, ip)):
            p = normalize_profile(profile(*rules))
            self.assertIs(may_need_domain(p, EXE, ip, 443), needs_name)
            got, address = match_transport(p, EXE, ip, 443, 'API.Example.')
            self.assertEqual((got['id'], address), (expected, dial))

    def test_missing_or_unsuitable_sni_cannot_override_ip_or_local_guard(self):
        p = normalize_profile(profile(rule(hosts=['*.example']), rule('block', id='ip', hosts=['203.0.113.0/24'])))
        for hint in (None, '', '127.0.0.1', 'localhost', 'fake@api.example', '203.0.113.18'):
            got, address = match_transport(p, EXE, '203.0.113.18', 443, hint)
            self.assertEqual((got['id'], address), ('ip', '203.0.113.18'))
        self.assertEqual(match_transport(p, EXE, '127.0.0.2', 443, 'api.example'), (None, '127.0.0.2'))
        self.assertFalse(may_need_domain(p, EXE, '::1', 443))
        local = normalize_profile(profile(rule('direct', hosts=['%ComputerName%', 'localhost', '::1', '127.0.0.1'])))
        self.assertFalse(may_need_domain(local, EXE, '203.0.113.18', 443))
        with self.assertRaises(ValueError):
            match_transport(p, EXE, 'api.example', 443)

    def test_literal_ipv4_ipv6_ranges_and_dns_identity(self):
        p = normalize_profile(profile(rule(hosts=['192.0.2.0/24', '2001:db8::a-2001:db8::c',
                                                'a?.bücher.example', '[2001:db8::42]'])))
        for host in ('192.0.2.255', '2001:db8::b', '[2001:db8:0::42]', 'ax.xn--bcher-kva.example'):
            self.assertIsNotNone(match_rule(p, 'a.exe', host, 80))
        for host in ('192.0.3.1', '2001:db8::d', 'aaa.bücher.example', 'no-such.example'):
            self.assertIsNone(match_rule(p, 'a.exe', host, 80))

    def test_loopback_unknown_ports_and_local_computer_always_use_direct(self):
        p = normalize_profile(profile(rule(), rule('direct', id='machine', hosts=['%ComputerName%'])))
        with patch.dict(os.environ, {'COMPUTERNAME': 'WORKSTATION'}):
            for host in ('127.0.0.2', '127.255.255.255', 'localhost.', 'a.localhost', '::ffff:127.0.0.2',
                         '::1', '0.0.0.0', '::'):
                self.assertIsNone(match_rule(p, 'a.exe', host, 443))
            self.assertEqual(match_rule(p, 'a.exe', 'workstation', 443)['action'], 'direct')
        for host in ('127.1', '2130706433', '0177.0.0.1', '0x7f000001', '[localhost]', 'api.example..'):
            with self.assertRaises(ValueError):
                match_rule(p, 'a.exe', host, 443)
        for port in (0, True, '443', 65536):
            with self.assertRaises(ValueError):
                match_rule(p, 'a.exe', 'api.example', port)

    def test_normalize_is_idempotent_and_does_not_modify_its_input(self):
        data = profile(rule(hosts=['Api.Example.'], ports=['08000 - 08001'], applications=['C:/Apps/toy.exe']))
        original = copy.deepcopy(data)
        normalized = normalize_profile(data)
        self.assertEqual(normalize_profile(normalized), normalized)
        self.assertEqual(normalized['rules'][0]['ports'], ['8000-8001'])
        self.assertEqual(normalized['proxies'][0]['host'], '::1')
        self.assertEqual(data, original)

    def test_ambiguous_or_unrepresentable_inputs_fail_instead_of_losing_criteria(self):
        updates = (dict(ports=['']), dict(ports=['443;80']), dict(ports=['65536']), dict(ports=['9-8']),
                   dict(ports='443'), dict(hosts=['', '*.example']), dict(hosts=['*', 'example.com']),
                   dict(hosts=['192.0.2.5/24']), dict(hosts=['2001:db8::3-2001:db8::1']),
                   dict(hosts=['10.0.0.*']), dict(hosts=['user:pass@host']), dict(hosts=['%Unknown%']),
                   dict(applications=['pid=1234']), dict(applications=[r'.\toy.exe']),
                   dict(applications=[r'C:\bin\..\toy.exe']), dict(applications=[r'\\?\C:\toy.exe']),
                   dict(applications=[r'\\*\share\toy.exe']), dict(applications=[r'C:toy.exe']),
                   dict(proxy_id='missing'), dict(action='direct'), dict(enabled='false'), dict(targets='*'))
        for update in updates:
            with self.subTest(update=update), self.assertRaises(ValueError):
                normalize_profile(profile({**rule(), **update}))
        for key in ('applications', 'hosts', 'ports'):
            p = profile(rule())
            del p['rules'][0][key]
            with self.assertRaises(ValueError):
                normalize_profile(p)


class ImportTests(unittest.TestCase):
    def test_windows_v4_resaved_format_102_preserves_the_scoped_policy(self):
        newer = (PPX.replace('version="101"', 'version="102"')
                 .replace('</Resolve>', '<BlockNonATypes enabled="false"/><ExclusionList OnlyFromListMode="false"/>'
                          '<DnsUdpMode>0</DnsUdpMode></Resolve>')
                 .replace('<ConnectionLoopDetection enabled="true"/>',
                          '<Encryption mode="basic"/><ConnectionLoopDetection enabled="true" resolve="true"/>'
                          '<Udp mode="mode_bypass"/><LeakPreventionMode enabled="false"/>'
                          '<HttpProxiesSupport enabled="false"/>'))
        self.assertEqual(import_ppx(newer), import_ppx(PPX))
        for old, new in (('mode_bypass', 'mode_proxy'), ('resolve="true"', 'resolve="false"'),
                         ('<DnsUdpMode>0', '<DnsUdpMode>1'), ('OnlyFromListMode="false"', 'OnlyFromListMode="true"'),
                         ('LeakPreventionMode enabled="false"', 'LeakPreventionMode enabled="true"')):
            self.assertIsNone(import_ppx(newer.replace(old, new))['profile'])

    def test_scoped_migration_round_trip_and_negative_controls(self):
        imported = import_ppx(PPX)
        self.assertTrue(imported['complete'], imported['warnings'])
        p = imported['profile']
        self.assertEqual(len(p['rules']), 2)
        self.assertEqual(p['proxies'][0]['type'], 'http')
        self.assertEqual(json.loads(json.dumps(p)), normalize_profile(p))
        matched = match_rule(p, EXE, 'api.example.com', 443)
        self.assertEqual(matched['name'], 'Cloud agent')
        self.assertEqual(matched['proxy_id'], p['proxies'][0]['id'])
        self.assertEqual(match_rule(p, EXE, '127.0.0.1', 443)['name'], 'Localhost')
        for application, host, port in ((EXE, 'api.example.com', 444), (EXE, 'api.example.net', 443),
                                        ('agent.exe', 'api.example.com', 443), (EXE, '203.0.113.10', 443)):
            self.assertIsNone(match_rule(p, application, host, port))

    def test_unsupported_features_never_return_partial_profile_or_credentials(self):
        secret = 'sensitive-fixture'
        pairs = (
            ('<Options>0</Options>', f'<Authentication enabled="true"><Password>{secret}</Password></Authentication>'),
            ('<Options>0</Options>', '<Options>48</Options>'),
            ('<ChainList/>', f'<ChainList><Chain>{secret}</Chain></ChainList>'),
            ('<ViaProxy enabled="false"/>', '<ViaProxy enabled="true"/>'),
            ('<AutoModeDetection enabled="false"/>', '<AutoModeDetection enabled="true"/>'),
            ('<ProcessOtherUsers enabled="false"/>', '<ProcessOtherUsers enabled="true"/>'),
            ('<Name>Cloud agent</Name>', '<Name>Cloud agent</Name><Network type="any"/>'),
            ('<Ports>443</Ports>', '<Porrts>443</Porrts>'),
            ('<Ports>443</Ports>', '<Ports>443</Ports><Ports>22</Ports>'),
            ('<Ports>443</Ports>', '<Ports>; ;</Ports>'),
            ('<Targets>api.example.com</Targets>', '<Targets>api.example.com;"</Targets>'),
            ('type="Proxy">100', 'type="Chain">100'),
            ('type="Proxy">100', 'type="Proxy">101'),
            ('<Name>Default</Name><Action type="Direct"/>', '<Name>Default</Name><Action type="Block"/>'),
            ('type="HTTPS"', 'type="HTTP"'),
            ('<Address>127.0.0.1</Address>', f'<Address>someone:{secret}@localhost</Address>'),
        )
        for old, new in pairs:
            result = import_ppx(PPX.replace(old, new))
            with self.subTest(old=old, new=new):
                self.assertFalse(result['complete'])
                self.assertIsNone(result['profile'])
                self.assertTrue(result['warnings'])
                self.assertNotIn(secret, str(result))

    def test_migration_refuses_to_relax_a_local_block_or_proxy_rule(self):
        source = PPX.replace('<Action type="Proxy">100</Action>', '<Action type="Block"/>')
        for targets in ('127.0.0.9', '127.0.0.0/8', '::ffff:7f00:20-::ffff:7f00:21', '*.localhost', '*'):
            result = import_ppx(source.replace('api.example.com', targets))
            self.assertFalse(result['complete'])
            self.assertIsNone(result['profile'])
            self.assertIn('本机', result['warnings'][0])
        for targets in ('127.0.0.1', 'api.example.com', '198.51.100.0/24'):
            # The earlier direct rule unconditionally protects 127.0.0.1.
            self.assertTrue(import_ppx(source.replace('api.example.com', targets))['complete'])

    def test_malformed_documents_and_external_entities(self):
        for text in ('', '<?xml version="1.0"?><invalid', 'x' * 524289,
                     PPX.replace('<ProxifierProfile version=', '<!DOCTYPE x [<!ENTITY s SYSTEM "file:///dummy">]><ProxifierProfile version='),
                     PPX.replace('version="101"', 'version="0"'), PPX.replace('Windows', 'Mac'),
                     PPX.replace('api.example.com', 'api.example.com\x00')):
            self.assertIsNone(import_ppx(text)['profile'])


if __name__ == '__main__':
    unittest.main()
