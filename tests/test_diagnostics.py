import unittest
from charmifi.diagnostics import analyze,interpret_dhcp
from charmifi.capture import bpf_for_client
from charmifi.system import sanitize_display

class TestDiagnostics(unittest.TestCase):
    def test_ap_unsupported(self):
        self.assertEqual(analyze('Failed: Operation not supported (-95)')[0]['code'],'AP_MODE_UNSUPPORTED')
    def test_dns_missing(self):
        self.assertEqual(analyze('dnsmasq: unknown interface wlan0')[0]['code'],'DHCP_INTERFACE_MISSING')
    def test_dhcp(self):
        self.assertEqual(interpret_dhcp('DHCPACK(wlan0) 192.168.50.2'),'DHCPACK')
    def test_ansi(self):
        self.assertNotIn('\x1b',sanitize_display('\x1b[31mERROR\x1b[0m\n'))
    def test_bpf(self):
        self.assertEqual(bpf_for_client('192.168.50.0/24',None,None,443),['(net 192.168.50.0/24) and (port 443)'])
