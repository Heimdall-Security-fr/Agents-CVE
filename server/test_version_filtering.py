"""Filtrage des CVE par version, avec des versions de paquets Debian/Ubuntu.
Reproduit le cas signalé : snapd 2.76.3+ubuntu22.04.1 ne doit plus remonter des
CVE corrigées dans des versions bien antérieures (2.54.x, 2.62…)."""
import os
import unittest

os.environ.setdefault("AGENT_AUTH_TOKEN", "a" * 32)
os.environ.setdefault("DASHBOARD_JWT_SECRET", "b" * 32)

from server import main_server


class ParseVersionTests(unittest.TestCase):
    def test_debian_ubuntu_rpm_versions_resolve_to_upstream(self):
        cases = {
            "2.76.3+ubuntu22.04.1": "2.76.3",     # ajout aval de la distribution
            "1.2.3-1ubuntu0.2": "1.2.3",          # révision Debian
            "2:8.2.3995-1ubuntu2": "8.2.3995",    # époque + révision
            "1.24.0-2": "1.24.0",                 # apt
            "2.54.2": "2.54.2",
            "8.9p1": "8.9",                       # OpenSSH
            "v1.2.3": "1.2.3",
            "10.0.19045.1234": "10.0.19045.1234", # build Windows inchangé
        }
        for raw, expected in cases.items():
            self.assertEqual(str(main_server._parse_ver(raw)), expected, raw)

    def test_unparseable_is_none(self):
        self.assertIsNone(main_server._parse_ver(""))
        self.assertIsNone(main_server._parse_ver("RELEASE"))


def _cpe(product, **bounds):
    return {"cpe_matches": [{"product": product, **bounds}], "affected_components": []}


def _affected(product, **version_entry):
    return {"cpe_matches": [], "product": product,
            "affected_components": [{"product": product, "versions": [{"status": "affected", **version_entry}]}]}


class SnapdRegressionTests(unittest.TestCase):
    INSTALLED = "2.76.3+ubuntu22.04.1"

    def affects(self, cve_doc):
        return main_server._cve_affects_version(self.INSTALLED, cve_doc, "snapd")

    def test_old_cves_fixed_long_ago_are_filtered_out(self):
        # CVE-2021-44731 : corrigée en 2.54.3 (NVD : versionEndExcluding)
        self.assertFalse(self.affects(_cpe("snapd", versionEndExcluding="2.54.3")))
        # CVE-2024-29068 : corrigée en 2.62
        self.assertFalse(self.affects(_cpe("snapd", versionEndExcluding="2.62")))
        # Même chose via affected_components (texte libre des CNA)
        self.assertFalse(self.affects(_affected("snapd", lessThan="2.54.3")))

    def test_a_cve_that_still_covers_the_installed_version_is_shown(self):
        self.assertTrue(self.affects(_cpe("snapd", versionEndExcluding="2.99")))
        self.assertTrue(self.affects(_cpe("snapd", versionStartIncluding="2.70",
                                          versionEndExcluding="2.80")))

    def test_root_version_heuristic_filters_old_cve_without_ranges(self):
        # Pas de range structuré, seulement la version racine du document CVE
        self.assertFalse(main_server._cve_affects_version(
            self.INSTALLED, {"cpe_matches": [], "affected_components": [],
                             "product": "snapd", "version": "2.54.2"}, "snapd"))


if __name__ == "__main__":
    unittest.main()
