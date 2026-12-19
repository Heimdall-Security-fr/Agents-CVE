"""Garde-fous de sécurité de l'API.

- Toute route /api/ exige une session dashboard ou le jeton agent, sauf une courte
  liste explicite : une route ajoutée sans décorateur fait échouer ce test.
- La connexion au dashboard limite les essais et ne révèle pas si un compte existe.
"""
import os
import re
import unittest
from unittest.mock import patch

os.environ.setdefault("AGENT_AUTH_TOKEN", "a" * 32)
os.environ.setdefault("DASHBOARD_JWT_SECRET", "b" * 32)

import mongomock

from server import main_server

# Routes volontairement publiques : nécessaires avant toute connexion.
PUBLIC_ROUTES = {
    ("GET", "/api/config"),                # URL du site CVE, lue par la page de connexion
    ("GET", "/api/auth/setup-status"),     # premier démarrage ?
    ("POST", "/api/auth/setup"),           # création du 1er admin (refusée dès qu'il en existe un)
    ("POST", "/api/auth/login"),
}


class _DbTestCase(unittest.TestCase):
    def setUp(self):
        self.db = mongomock.MongoClient().db
        p = patch.object(main_server.mongo, "db", self.db)
        p.start()
        self.addCleanup(p.stop)
        main_server._login_failures.clear()
        self.client = main_server.app.test_client()


class RoutesRequireAuthenticationTests(_DbTestCase):
    def test_every_api_route_rejects_anonymous_requests(self):
        self.db.agents.insert_one({"hostname": "srv", "ip_address": "10.0.0.5",
                                   "vulnerabilities": [], "software": []})
        open_routes = []
        for rule in main_server.app.url_map.iter_rules():
            if not rule.rule.startswith("/api/"):
                continue
            url = re.sub(r"<[^>]+>", "srv", rule.rule)
            for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
                if (method, rule.rule) in PUBLIC_ROUTES:
                    continue
                status = self.client.open(url, method=method, json={}).status_code
                if status != 401:
                    open_routes.append(f"{method} {rule.rule} → {status}")
        self.assertEqual(open_routes, [], "routes accessibles sans authentification")

    def test_inventory_needs_a_dashboard_session(self):
        self.db.agents.insert_one({"hostname": "srv", "ip_address": "10.0.0.5", "vulnerabilities": []})
        self.assertEqual(self.client.get("/api/agents").status_code, 401)
        token = main_server._create_dashboard_token({"_id": "u1", "email": "a@b.c", "role": "codir"})
        r = self.client.get("/api/agents", headers={"Authorization": "Bearer " + token})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()[0]["hostname"], "srv")

    def test_cve_exceptions_are_an_admin_decision_not_an_agent_one(self):
        body = {"cve_id": "CVE-2024-1", "product": "openssl"}
        r = self.client.post("/api/agents/srv/suppress", json=body,
                             headers={"x-agent-token": main_server.AGENT_AUTH_TOKEN})
        self.assertEqual(r.status_code, 401)        # jeton agent commun à tout le parc : refusé
        viewer = main_server._create_dashboard_token({"_id": "u2", "email": "v@b.c", "role": "codir"})
        r = self.client.post("/api/agents/srv/suppress", json=body, headers={"Authorization": "Bearer " + viewer})
        self.assertEqual(r.status_code, 403)
        admin = main_server._create_dashboard_token({"_id": "u3", "email": "a@b.c", "role": "admin"})
        r = self.client.post("/api/agents/srv/suppress", json=body, headers={"Authorization": "Bearer " + admin})
        self.assertEqual(r.status_code, 201)


class LoginThrottleTests(_DbTestCase):
    def setUp(self):
        super().setUp()
        self.db.dashboard_users.insert_one({"_id": "u1", "email": "admin@example.com", "role": "admin",
                                            "password_hash": main_server._hash_pw("le-bon-mot-de-passe")})

    def login(self, password, email="admin@example.com", ip="203.0.113.7"):
        return self.client.post("/api/auth/login", json={"email": email, "password": password},
                                environ_base={"REMOTE_ADDR": ip})

    def test_account_is_locked_after_five_failures(self):
        for _ in range(main_server.LOGIN_MAX_PER_ACCOUNT):
            self.assertEqual(self.login("faux").status_code, 401)
        r = self.login("le-bon-mot-de-passe")          # même le bon mot de passe attend
        self.assertEqual(r.status_code, 429)
        self.assertGreater(int(r.headers["Retry-After"]), 0)
        self.assertIn("Trop de tentatives", r.get_json()["error"])

    def test_lock_does_not_affect_another_address(self):
        for _ in range(main_server.LOGIN_MAX_PER_ACCOUNT):
            self.login("faux", ip="203.0.113.7")
        self.assertEqual(self.login("le-bon-mot-de-passe", ip="198.51.100.2").status_code, 200)

    def test_lock_expires(self):
        for _ in range(main_server.LOGIN_MAX_PER_ACCOUNT):
            self.login("faux")
        later = main_server.time.time() + main_server.LOGIN_WINDOW + 1
        with patch.object(main_server.time, "time", return_value=later):
            self.assertEqual(self.login("le-bon-mot-de-passe").status_code, 200)

    def test_success_resets_the_account_counter(self):
        for _ in range(main_server.LOGIN_MAX_PER_ACCOUNT - 1):
            self.login("faux")
        self.assertEqual(self.login("le-bon-mot-de-passe").status_code, 200)
        for _ in range(main_server.LOGIN_MAX_PER_ACCOUNT - 1):
            self.assertEqual(self.login("faux").status_code, 401)

    def test_password_spraying_from_one_address_is_stopped(self):
        for i in range(main_server.LOGIN_MAX_PER_IP):
            self.login("Printemps2026!", email=f"user{i}@example.com")
        self.assertEqual(self.login("Printemps2026!", email="autre@example.com").status_code, 429)

    def test_unknown_account_costs_a_password_check(self):
        """Même coût bcrypt qu'un compte réel : le temps de réponse ne révèle pas les comptes."""
        with patch.object(main_server, "_check_pw", wraps=main_server._check_pw) as check:
            self.assertEqual(self.login("faux", email="inconnu@example.com").status_code, 401)
        self.assertEqual(check.call_count, 1)


class PasswordHashTests(unittest.TestCase):
    def test_long_passphrase_does_not_crash(self):
        """bcrypt ≥ 5 lève une erreur au-delà de 72 octets ; on tronque comme avant."""
        long_pw = "une très longue phrase de passe pleine d'accents éàèùç " * 3
        hashed = main_server._hash_pw(long_pw)
        self.assertTrue(main_server._check_pw(long_pw, hashed))
        self.assertFalse(main_server._check_pw("autre", hashed))

    def test_corrupted_hash_is_a_failed_login_not_a_crash(self):
        self.assertFalse(main_server._check_pw("x", "$2b$12$abimé"))


class AgentUpdateUrlTests(_DbTestCase):
    def version(self, extra_headers=None, **kw):
        headers = {"x-agent-token": main_server.AGENT_AUTH_TOKEN, **(extra_headers or {})}
        return self.client.get("/api/agent/version", headers=headers, **kw).get_json()

    def test_download_url_uses_the_address_the_agent_reached(self):
        url = self.version(base_url="http://heimdall.lan:4000")["download_url"]
        self.assertEqual(url, "http://heimdall.lan:4000/api/download/agent/windows/exe")

    def test_download_url_follows_https_behind_a_reverse_proxy(self):
        url = self.version(base_url="http://heimdall.example.com",
                           extra_headers={"X-Forwarded-Proto": "https"})["download_url"]
        self.assertEqual(url, "https://heimdall.example.com/api/download/agent/windows/exe")


class AgentKeyTests(_DbTestCase):
    """Clé propre à chaque machine : une machine compromise qui connaît le jeton
    commun ne doit pas pouvoir parler au nom d'une autre."""
    TOKEN = {"x-agent-token": main_server.AGENT_AUTH_TOKEN}

    def report(self, key=None, enroll=True, hostname="srv-web"):
        headers = dict(self.TOKEN)
        if enroll:
            headers["x-agent-enroll"] = "1"
        if key:
            headers["x-agent-key"] = key
        with patch.object(main_server, "correlate_vulnerabilities", return_value=([], True)):
            return self.client.post("/api/agents/report", headers=headers,
                                    json={"hostname": hostname, "software": [{"product": "x", "version": "1"}]})

    def heartbeat(self, key=None, hostname="srv-web"):
        headers = dict(self.TOKEN, **({"x-agent-key": key} if key else {}))
        return self.client.post(f"/api/agents/{hostname}/heartbeat", headers=headers, json={})

    def enroll(self):
        r = self.report()
        self.assertEqual(r.status_code, 200)
        key = r.get_json()["agent_key"]
        self.assertEqual(self.report(key=key).status_code, 200)      # 1re utilisation : activée
        return key

    def test_key_is_issued_then_enforced(self):
        key = self.enroll()
        self.assertEqual(main_server._agent_key_state(self.db.agents.find_one({"hostname": "srv-web"})), "active")
        self.assertEqual(self.heartbeat(key).status_code, 200)
        r = self.heartbeat()                                   # autre machine, jeton commun seul
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.get_json()["error"], "agent_key_required")
        self.assertEqual(self.heartbeat("mauvaise-cle").get_json()["error"], "agent_key_invalid")
        self.assertEqual(self.report(key=None).status_code, 401)
        self.assertNotIn("agent_key", self.report(key=key).get_json())   # pas de nouvelle clé

    def test_lost_key_before_first_use_does_not_lock_the_agent_out(self):
        first = self.report().get_json()["agent_key"]          # réponse perdue côté agent
        second = self.report().get_json()["agent_key"]         # l'agent redemande
        self.assertNotEqual(first, second)
        r = self.report(key=first)                             # ancienne clé : pas bloqué…
        self.assertEqual(r.status_code, 200)
        self.assertEqual(main_server._agent_key_state(self.db.agents.find_one({"hostname": "srv-web"})), "pending")
        third = r.get_json()["agent_key"]                      # …et une nouvelle clé lui est remise
        self.assertEqual(self.report(key=third).status_code, 200)
        self.assertEqual(main_server._agent_key_state(self.db.agents.find_one({"hostname": "srv-web"})), "active")

    def test_old_agents_without_enrollment_keep_working(self):
        r = self.report(enroll=False)
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("agent_key", r.get_json())
        self.assertEqual(self.heartbeat().status_code, 200)

    def test_admin_reset_allows_re_enrollment_after_reinstall(self):
        self.enroll()
        admin = main_server._create_dashboard_token({"_id": "a", "email": "a@b.c", "role": "admin"})
        viewer = main_server._create_dashboard_token({"_id": "v", "email": "v@b.c", "role": "codir"})
        self.assertEqual(self.client.post("/api/agents/srv-web/reset-key",
                                          headers={"Authorization": "Bearer " + viewer}).status_code, 403)
        self.assertEqual(self.client.post("/api/agents/srv-web/reset-key",
                                          headers={"Authorization": "Bearer " + admin}).status_code, 200)
        r = self.report()                                       # machine réinstallée, sans clé
        self.assertEqual(r.status_code, 200)
        self.assertIn("agent_key", r.get_json())

    def test_dashboard_sees_the_state_never_the_hash(self):
        self.enroll()
        token = main_server._create_dashboard_token({"_id": "a", "email": "a@b.c", "role": "admin"})
        auth = {"Authorization": "Bearer " + token}
        listed = self.client.get("/api/agents", headers=auth).get_json()[0]
        self.assertEqual(listed["agent_key_state"], "active")
        self.assertNotIn("agent_key", listed)
        for path in ("/api/agents/srv-web", "/api/agents/srv-web/inventory", "/api/agents/srv-web/software"):
            body = self.client.get(path, headers=auth).get_data(as_text=True)
            self.assertNotIn("pending_hash", body, path)
            self.assertNotIn('"hash"', body, path)

    def test_each_machine_has_its_own_key(self):
        key_a = self.enroll()
        r = self.report(key=key_a, hostname="srv-db")           # la clé de A ne vaut rien pour B
        self.assertEqual(r.status_code, 200)                    # B n'a pas encore de clé : accepté…
        self.assertIn("agent_key", r.get_json())                # …et reçoit la sienne
        key_b = r.get_json()["agent_key"]
        self.assertNotEqual(key_a, key_b)
        self.assertEqual(self.heartbeat(key_b).status_code, 401)    # A protégée contre la clé de B
        self.assertEqual(self.heartbeat(key_b, hostname="srv-db").status_code, 200)


if __name__ == "__main__":
    unittest.main()
