import unittest
from ioclens import extract
from triage import collect, rank

class TriageTest(unittest.TestCase):
    def test_rank_and_ignore_lookalikes(self):
        iocs = extract("bad-update[.]example 203.0.113[.]77 192.168.1.5")
        logs = [("a.log", ["192.168.1.5 query bad-update.example\n",
                           "192.168.1.5 -> 203.0.113.77:443\n",
                           "192.168.1.8 -> 203.0.113.7:443\n"])]
        self.assertEqual(rank(collect(iocs, logs)), [("192.168.1.5", 50)])

if __name__ == "__main__":
    unittest.main()
