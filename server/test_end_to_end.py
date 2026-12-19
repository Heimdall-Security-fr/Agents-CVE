"""De bout en bout : un agent envoie son inventaire, le serveur interroge l'API CVE
(simulée) et le dashboard affiche les CVE qui concernent vraiment la version
installée. Couvre l'enchaînement complet rapport → corrélation → filtrage par
version → stockage → API du dashboard."""
import json
import os
import unittest
from unittest.mock import patch

os.environ.setdefault("AGENT_AUTH_TOKEN", "a" * 32)
os.environ.setdefault("DASHBOARD_JWT_SECRET", "b" * 32)

import mongomock
import requests

from server import main_server

CVE_RESULTS = {
    "snapd": [
        # Corrigée depuis longtemps : ne doit pas remonter sur 2.76.3
        {"id": "CVE-2021-44731", "product": "snapd", "vendor": "canonical", "cvss_score": 7.8,
         "description": "ancienne", "cpe_matches": [{"product": "snapd", "versionEndExcluding": "2.54.3"}],
         "affected_components": []},
        # Concerne encore la version installée
        {"id": "CVE-2026-11111", "product": "snapd", "vendor": "canonical", "cvss_score": 9.8,
         "epss_score": 0.4, "description": "actuelle",
         "cpe_matches": [{"product": "snapd", "versionEndExcluding": "2.99"}], "affected_components": []},
        # Document sans identifiant CVE valide : ignoré
        {"id": "pas-une-cve", "product": "snapd", "cvss_score": 10},
    ],
}


class FakeCveApi:
    def __init__(self):
        self.searches = []

    def __call__(self, method, url, **kwargs):
        response = requests.Response()
        response.status_code = 200
        if "/cves/search" in url:
            product = (kwargs.get("params") or {}).get("query", "")
            self.searches.append(product)
            response._content = json.dumps({"results": CVE_RESULTS.get(product, [])}).encode()
        else:                                   # quota, check-in…
            response._content = b"{}"
        return response


class InventoryToDashboardTests(unittest.TestCase):
    def setUp(self):
        self.db = mongomock.MongoClient().db
        main_server._cve_block_state.update(loaded=False, doc=None)
        self.api = FakeCveApi()
        for p in (patch.object(main_server.mongo, "db", self.db),
                  patch.object(main_server, "SERVER_CVE_API_KEY", "cle-serveur"),
                  patch.object(main_server, "_api_version_search_enabled", return_value=False),
                  patch.object(main_server, "_claim_cve_query", return_value=True),
                  patch.object(main_server.requests, "request", self.api)):
            p.start()
            self.addCleanup(p.stop)
        self.client = main_server.app.test_client()
        token = main_server._create_dashboard_token({"_id": "u", "email": "a@b.c", "role": "admin"})
        self.dashboard = {"Authorization": "Bearer " + token}

    def send_inventory(self, snapd_version):
        r = self.client.post("/api/agents/report", headers={"x-agent-token": main_server.AGENT_AUTH_TOKEN},
                             json={"hostname": "srv-ubuntu", "os": "Linux", "agent_version": "1.1.60",
                                   "software": [{"vendor": "snapd", "product": "snapd", "version": snapd_version},
                                                {"vendor": "adduser", "product": "adduser", "version": "3.137"}]})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        # Le cache de recherche est par jour : on le vide pour simuler une nouvelle analyse.
        self.db.cve_search_cache.delete_many({})

    def dashboard_view(self):
        agents = self.client.get("/api/agents", headers=self.dashboard).get_json()
        detail = self.client.get("/api/agents/srv-ubuntu", headers=self.dashboard).get_json()
        shown = sorted(c["cve_id"] for v in detail.get("vulnerabilities", []) for c in v["cves"])
        return agents[0], shown

    def test_only_cves_affecting_the_installed_version_are_shown(self):
        self.send_inventory("2.76.3+ubuntu22.04.1")
        self.assertIn("snapd", self.api.searches)
        summary, shown = self.dashboard_view()
        self.assertEqual(shown, ["CVE-2026-11111"])
        self.assertEqual(summary["cve_count"], 1)
        self.assertEqual(summary["critical_count"], 1)

    def test_updating_the_package_clears_the_cve(self):
        self.send_inventory("2.76.3+ubuntu22.04.1")
        self.send_inventory("3.0.1+ubuntu22.04")           # mise à jour du paquet
        summary, shown = self.dashboard_view()
        self.assertEqual(shown, [])
        self.assertEqual(summary["cve_count"], 0)


if __name__ == "__main__":
    unittest.main()
