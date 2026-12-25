import unittest
from charmifi.validation import validate_run, network_plan, ValidationError, subnet, ssid, password

class TestValidation(unittest.TestCase):
    def test_defaults(self):
        d=validate_run({})
        self.assertEqual(d['network'],'192.168.50.0/24')
        self.assertEqual(d['format'],'both')
    def test_plan_24(self):
        p=network_plan('192.168.50.0/24')
        self.assertEqual(p.gateway,'192.168.50.1')
        self.assertEqual(p.dhcp_first,'192.168.50.100')
        self.assertEqual(p.dhcp_last,'192.168.50.200')
    def test_plan_small(self):
        p=network_plan('10.4.0.0/29')
        self.assertEqual(p.dhcp_first,'10.4.0.2')
        self.assertEqual(p.dhcp_last,'10.4.0.6')
    def test_missing_profile_parameter(self):
        with self.assertRaises(ValidationError):validate_run({'ssid':'X'})
    def test_invalid_ssid(self):
        with self.assertRaises(ValidationError):ssid('a\nchannel=11')
    def test_invalid_password(self):
        with self.assertRaises(ValidationError):password('abc')
    def test_invalid_net(self):
        for v in ('8.8.8.0/24','192.168.50.8/24','192.168.50.0/30','::1/64','10.0.0.0/8'):
            with self.subTest(v=v),self.assertRaises(ValidationError):subnet(v)
    def test_bool_type(self):
        with self.assertRaises(ValidationError):validate_run({'silent':'false'})
    def test_unknown_field(self):
        with self.assertRaises(ValidationError):validate_run({'shell':'/bin/sh'})
    def test_silent_requires_output(self):
        with self.assertRaises(ValidationError):validate_run({'silent':True})
    def test_silent_verbose(self):
        with self.assertRaises(ValidationError):validate_run({'silent':True,'verbose':True,'output':'/tmp/foo'})
    def test_mitm_silent_pcap(self):
        d=validate_run({'silent':True,'emudhra':True,'output':'/tmp/foo','format':'pcap'})
        self.assertEqual(d['format'],'pcap')
    def test_conflicting_interfaces(self):
        with self.assertRaises(ValidationError):validate_run({'ap_iface':'wlan0','wan_iface':'wlan0'})
    def test_source_scope(self):
        with self.assertRaises(ValidationError):validate_run({'src':'10.5.0.4'})
    def test_rfc1918_boundary(self):
        with self.assertRaises(ValidationError):subnet('172.0.0.0/16')
