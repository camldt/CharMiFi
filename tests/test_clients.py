import unittest
from charmifi.clients import parse_stations,parse_leases
class TestClients(unittest.TestCase):
    def test_parse(self):
        s='Station aa:bb:cc:dd:ee:ff (on wlan1)\n\tsignal: -43 dBm\n\tconnected time: 50 seconds'
        self.assertEqual(parse_stations(s)[0]['signal_dbm'],-43)
    def test_lease(self):
        self.assertEqual(parse_leases('123 aa:bb:cc:dd:ee:ff 192.168.50.2 phone *')['aa:bb:cc:dd:ee:ff']['hostname'],'phone')
