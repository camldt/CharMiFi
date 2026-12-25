import unittest
from unittest.mock import patch
from charmifi.firewall import Firewall

class TestFirewall(unittest.TestCase):
    def test_scope_and_cleanup(self):
        invoked=[]
        def fake(name,args,check=False):
            invoked.append((name,args))
            class Result:
                returncode=0
                stderr=''
                stdout=''
            return Result()
        with patch('charmifi.firewall.cmd',fake):
            f=Firewall('wlan1','eth0','192.168.50.0/24',True)
            f.setup();f.teardown()
        self.assertTrue(any(x[1][-1]=='MASQUERADE' for x in invoked))
        self.assertTrue(any('CHARMIFI_MITM' in x[1] for x in invoked))
        self.assertFalse(any(x[1][:3]==['-w','-t','filter'] and '-F' in x[1] and 'INPUT' in x[1] for x in invoked))
        self.assertTrue(any(x[1][3]=='-D' for x in invoked))
