"""CVE corrigées par Debian/Ubuntu sans changer la version d'origine (rétroportage) :
elles ne doivent plus être affichées, mais une CVE n'est jamais masquée dans le doute."""
import json
import os
import unittest
from unittest.mock import patch

os.environ.setdefault("AGENT_AUTH_TOKEN", "a" * 32)
os.environ.setdefault("DASHBOARD_JWT_SECRET", "b" * 32)

import mongomock
import requests

from server import main_server

UBUNTU_2204 = {"id": "ubuntu", "version_id": "22.04", "version": "22.04.5 LTS (Jammy Jellyfish)"}


def _vuln(product, version, *cve_ids):
    return {"product": product, "name": product, "version": version, "cves_count": len(cve_ids),
            "cves": [{"cve_id": c, "cvss_score": 9.8} for c in cve_ids]}


class FakeOsv:
    """querybatch : pour chaque paquet, la 1re requête (sans version) renvoie les CVE
    connues de la distribution, la 2e celles qui touchent la version installée."""
    def __init__(self, data=None, status=200, more_pages=False):
        self.data, self.status, self.more_pages, self.calls = data or {}, status, more_pages, []

    def __call__(self, url, json=None, timeout=None):
        self.calls.append(json)
        r = requests.Response()
        r.status_code = self.status
        results = []
        for q in (json or {}).get("queries", []):
            known, affecting = self.data.get(q["package"]["name"], ([], []))
            ids = affecting if "version" in q else known
            res = {"vulns": [{"id": f"UBUNTU-{c}"} for c in ids] + [{"id": "USN-1234-1"}]}
            if self.more_pages and "version" in q:
                res["next_page_token"] = "suite"
            results.append(res)
        r._content = __import__("json").dumps({"results": results}).encode()
        return r


class EcosystemTests(unittest.TestCase):
    def test_distributions_map_to_osv_ecosystems(self):
        eco = main_server._osv_ecosystem
        self.assertEqual(eco(UBUNTU_2204), "Ubuntu:22.04:LTS")
        self.assertEqual(eco({"id": "ubuntu", "version_id": "24.10", "version": "24.10 (Oracular)"}), "Ubuntu:24.10")
        self.assertEqual(eco({"id": "debian", "version_id": "12", "version": "12 (bookworm)"}), "Debian:12")
        self.assertIsNone(eco({"id": "rocky", "version_id": "9.4"}))
        self.assertIsNone(eco(None))

    def test_untrusted_distro_is_validated(self):
        self.assertIsNone(main_server._sanitize_distro({"id": "ubuntu; drop", "version_id": "22.04"}))
        self.assertIsNone(main_server._sanitize_distro("ubuntu"))
        self.assertEqual(main_server._sanitize_distro({"id": "Ubuntu", "version_id": "22.04"})["id"], "ubuntu")


class DropDistroFixedTests(unittest.TestCase):
    def setUp(self):
        self.db = mongomock.MongoClient().db
        main_server._osv_down_until = 0.0
        for p in (patch.object(main_server.mongo, "db", self.db),
                  patch.object(main_server, "OSV_DISTRO_CHECK", True)):
            p.start()
            self.addCleanup(p.stop)

    def run_filter(self, osv, vulns, software=None, distro=UBUNTU_2204):
        software = software or [{"product": v["product"], "version": v["version"]} for v in vulns]
        with patch.object(main_server.requests, "post", osv):
            return main_server._drop_distro_fixed(vulns, software, distro)

    def test_cve_fixed_by_ubuntu_is_hidden_others_are_kept(self):
        osv = FakeOsv({"snapd": (["CVE-2024-29068", "CVE-2024-5138"], ["CVE-2024-5138"])})
        vulns, dropped = self.run_filter(osv, [_vuln("snapd", "2.66.1+22.04",
                                                     "CVE-2024-29068",      # corrigée par Ubuntu
                                                     "CVE-2024-5138",       # toujours présente
                                                     "CVE-2026-99999")])    # inconnue d'Ubuntu : gardée
        self.assertEqual([c["cve_id"] for c in vulns[0]["cves"]], ["CVE-2024-5138", "CVE-2026-99999"])
        self.assertEqual(vulns[0]["cves_count"], 2)
        self.assertEqual(dropped, [{"product": "snapd", "cve_id": "CVE-2024-29068"}])

    def test_package_with_only_fixed_cves_disappears(self):
        osv = FakeOsv({"snapd": (["CVE-2024-29068"], [])})
        vulns, _ = self.run_filter(osv, [_vuln("snapd", "2.66.1+22.04", "CVE-2024-29068")])
        self.assertEqual(vulns, [])

    def test_source_package_name_and_version_are_queried(self):
        osv = FakeOsv({"openssl": (["CVE-2023-0001"], [])})
        software = [{"product": "libssl3", "version": "3.0.2-0ubuntu1.18",
                     "source": "openssl", "source_version": "3.0.2-0ubuntu1.18"}]
        vulns, dropped = self.run_filter(osv, [_vuln("libssl3", "3.0.2-0ubuntu1.18", "CVE-2023-0001")], software)
        self.assertEqual(vulns, [])
        sent = osv.calls[0]["queries"]
        self.assertEqual(sent[0]["package"], {"name": "openssl", "ecosystem": "Ubuntu:22.04:LTS"})
        self.assertEqual(sent[1]["version"], "3.0.2-0ubuntu1.18")

    def test_incomplete_answer_hides_nothing(self):
        osv = FakeOsv({"linux": (["CVE-2024-1"], [])}, more_pages=True)
        vulns, dropped = self.run_filter(osv, [_vuln("linux", "6.8.0-40.40", "CVE-2024-1")])
        self.assertEqual(len(vulns[0]["cves"]), 1)
        self.assertEqual(dropped, [])

    def test_osv_down_hides_nothing_and_is_not_retried_for_an_hour(self):
        down = FakeOsv(status=503)
        vulns, dropped = self.run_filter(down, [_vuln("snapd", "2.66.1+22.04", "CVE-2024-29068")])
        self.assertEqual((len(vulns), dropped), (1, []))
        again = FakeOsv({"snapd": (["CVE-2024-29068"], [])})
        self.run_filter(again, [_vuln("snapd", "2.66.1+22.04", "CVE-2024-29068")])
        self.assertEqual(again.calls, [])

    def test_answers_are_cached(self):
        osv = FakeOsv({"snapd": (["CVE-2024-29068"], [])})
        self.run_filter(osv, [_vuln("snapd", "2.66.1+22.04", "CVE-2024-29068")])
        self.run_filter(osv, [_vuln("snapd", "2.66.1+22.04", "CVE-2024-29068")])
        self.assertEqual(len(osv.calls), 1)

    def test_non_debian_hosts_and_disabled_check_are_untouched(self):
        osv = FakeOsv({"snapd": (["CVE-2024-29068"], [])})
        v = [_vuln("snapd", "2.66.1", "CVE-2024-29068")]
        self.assertEqual(self.run_filter(osv, v, distro={"id": "rocky", "version_id": "9"})[0], v)
        self.assertEqual(self.run_filter(osv, v, distro=None)[0], v)
        with patch.object(main_server, "OSV_DISTRO_CHECK", False):
            self.assertEqual(self.run_filter(osv, v)[0], v)
        self.assertEqual(osv.calls, [])


class AgentReportTests(unittest.TestCase):
    """Le rapport de l'agent transmet sa distribution ; le filtre s'applique."""
    def test_report_hides_cve_fixed_by_distribution(self):
        db = mongomock.MongoClient().db
        main_server._osv_down_until = 0.0
        vulns = [_vuln("snapd", "2.66.1+22.04", "CVE-2024-29068", "CVE-2024-5138")]
        osv = FakeOsv({"snapd": (["CVE-2024-29068", "CVE-2024-5138"], ["CVE-2024-5138"])})
        with patch.object(main_server.mongo, "db", db), \
                patch.object(main_server, "OSV_DISTRO_CHECK", True), \
                patch.object(main_server, "correlate_vulnerabilities", return_value=(vulns, True)), \
                patch.object(main_server.requests, "post", osv):
            r = main_server.app.test_client().post(
                "/api/agents/report", headers={"x-agent-token": main_server.AGENT_AUTH_TOKEN},
                json={"hostname": "srv", "distro": UBUNTU_2204,
                      "software": [{"product": "snapd", "version": "2.66.1+22.04"}]})
        self.assertEqual(r.status_code, 200)
        agent = db.agents.find_one({"hostname": "srv"})
        self.assertEqual([c["cve_id"] for c in agent["vulnerabilities"][0]["cves"]], ["CVE-2024-5138"])
        self.assertEqual(agent["cve_count"], 1)
        self.assertEqual(agent["distro"]["id"], "ubuntu")
        self.assertEqual(agent["distro_fixed_cves"], [{"product": "snapd", "cve_id": "CVE-2024-29068"}])


if __name__ == "__main__":
    unittest.main()
