import unittest
from datetime import datetime, timedelta
from pathlib import Path

from sentinel.detector import detect_bruteforce
from sentinel.parser import Event, parse_file, parse_line
from sentinel.report import to_markdown

DATA = Path(__file__).resolve().parent.parent / "data" / "auth.log"


def failures(ip, count, start=datetime(2026, 11, 27, 3, 0), step=timedelta(seconds=30)):
    return [Event(start + step * i, "h", "failed", "root", ip, "") for i in range(count)]


class ParserTests(unittest.TestCase):
    def test_failed_password(self):
        e = parse_line("Nov 27 03:12:44 bastion sshd[3412]: Failed password for root "
                       "from 198.51.100.23 port 51234 ssh2")
        self.assertEqual((e.kind, e.user, e.ip), ("failed", "root", "198.51.100.23"))
        self.assertEqual(e.timestamp, datetime(2026, 11, 27, 3, 12, 44))

    def test_accepted(self):
        e = parse_line("Nov  7 09:00:01 bastion sshd[1]: Accepted publickey for deploy "
                       "from 10.0.0.10 port 50000 ssh2")
        self.assertEqual((e.kind, e.user, e.timestamp.day), ("accepted", "deploy", 7))

    def test_invalid_user(self):
        e = parse_line("Nov 27 04:10:00 bastion sshd[9]: Invalid user oracle from 203.0.113.66 port 49270")
        self.assertIsNotNone(e, "les lignes 'Invalid user' doivent être reconnues")
        self.assertEqual((e.kind, e.user, e.ip), ("invalid_user", "oracle", "203.0.113.66"))

    def test_ignores_other_lines(self):
        self.assertIsNone(parse_line("Nov 27 07:00:00 bastion sshd[2]: pam_unix(sshd:session): closed"))
        self.assertIsNone(parse_line("ceci n'est pas un log"))


class DetectorTests(unittest.TestCase):
    def test_bruteforce_detected(self):
        alerts = detect_bruteforce(failures("198.51.100.23", 12))
        self.assertEqual([a.ip for a in alerts], ["198.51.100.23"])
        self.assertEqual(alerts[0].attempts, 12)

    def test_below_threshold(self):
        self.assertEqual(detect_bruteforce(failures("1.2.3.4", 4)), [])

    def test_exact_threshold_alerts(self):
        self.assertEqual(len(detect_bruteforce(failures("1.2.3.4", 5))), 1,
                         "5 échecs (= seuil) doivent déclencher une alerte")

    def test_spread_out_failures_ignored(self):
        self.assertEqual(detect_bruteforce(failures("1.2.3.4", 6, step=timedelta(minutes=12))), [])

    def test_compromise_flagged(self):
        events = failures("192.0.2.10", 6)
        events.append(Event(events[-1].timestamp + timedelta(minutes=1), "h", "accepted",
                            "backup", "192.0.2.10", ""))
        self.assertTrue(detect_bruteforce(events)[0].compromised)


class EndToEndTests(unittest.TestCase):
    def test_sample_log(self):
        alerts = {a.ip: a for a in detect_bruteforce(parse_file(DATA))}
        self.assertEqual(set(alerts), {"198.51.100.23", "203.0.113.66", "192.0.2.10"})
        self.assertTrue(alerts["192.0.2.10"].compromised)
        self.assertIn("| 198.51.100.23 | 12 |", to_markdown(list(alerts.values()), "auth.log"))


if __name__ == "__main__":
    unittest.main()
