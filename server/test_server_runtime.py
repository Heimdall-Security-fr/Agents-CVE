"""Fils de fond du serveur : une erreur passagère ne doit pas les arrêter définitivement."""
import os
import unittest
from unittest.mock import patch

os.environ.setdefault("AGENT_AUTH_TOKEN", "a" * 32)
os.environ.setdefault("DASHBOARD_JWT_SECRET", "b" * 32)

from server import main_server


class SupervisorTests(unittest.TestCase):
    def test_job_is_restarted_after_an_error(self):
        calls = {"n": 0}

        def flaky():
            calls["n"] += 1
            if calls["n"] < 3:
                raise RuntimeError("MongoDB indisponible")

        with patch.object(main_server.time, "sleep", lambda *_: None), \
                patch.object(main_server.logger, "exception"):
            main_server._supervise("test", flaky)
        self.assertEqual(calls["n"], 3)

    def test_backoff_is_capped_at_five_minutes(self):
        delays = []

        def always_fail():
            if len(delays) >= 10:
                return
            raise RuntimeError("boom")

        with patch.object(main_server.time, "sleep", delays.append), \
                patch.object(main_server.logger, "exception"):
            main_server._supervise("test", always_fail)
        self.assertEqual(delays[0], 5)
        self.assertEqual(max(delays), 300)

    def test_every_background_job_is_supervised(self):
        started = []
        with patch.object(main_server, "_spawn", lambda name, target, *a: started.append(name)), \
                patch.object(main_server, "_seed_default_admin"):
            main_server._start_background_jobs()
        self.assertEqual(set(started), {"RssInitial", "RssScheduler", "DailyCveScheduler", "MailScheduler"})


if __name__ == "__main__":
    unittest.main()
