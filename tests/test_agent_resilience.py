"""Garde-fous : le superviseur relance un fil qui plante, et la tâche de service
(schtasks/XML) est bien formée. Les fonctions sont extraites des agents, qui ne
s'importent pas tels quels hors Windows (interface graphique, registre)."""
import ast
import os
import unittest
import xml.etree.ElementTree as ET
from unittest.mock import patch


def _extract(source_path, names, extra_globals=None):
    tree = ast.parse(open(source_path, encoding="utf-8").read())
    wanted = set(names)
    nodes = [n for n in tree.body
             if (isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in wanted)
             or (isinstance(n, ast.Assign) and any(getattr(t, "id", None) in wanted for t in n.targets))]
    ns = {"os": os, "time": __import__("time"), "threading": __import__("threading"),
          "subprocess": __import__("subprocess"), "logger": _SilentLogger()}
    ns.update(extra_globals or {})
    exec(compile(ast.Module(body=nodes, type_ignores=[]), source_path, "exec"), ns)
    return ns


class _SilentLogger:
    def exception(self, *a, **k): pass
    def info(self, *a, **k): pass
    def warning(self, *a, **k): pass
    def error(self, *a, **k): pass


HERE = os.path.dirname(__file__)
LINUX = os.path.join(HERE, "..", "mini_agent.py")
WINDOWS = os.path.join(HERE, "..", "windows_agent_tray.py")


class SupervisorTests(unittest.TestCase):
    def test_crashed_thread_is_restarted_until_it_succeeds(self):
        ns = _extract(LINUX, {"_supervise"})
        calls = {"n": 0}

        def flaky():
            calls["n"] += 1
            if calls["n"] < 3:
                raise RuntimeError("boom")
            # 3e appel : succès → le superviseur s'arrête

        with patch.object(ns["time"], "sleep", lambda *_: None):
            ns["_supervise"]("test", flaky)
        self.assertEqual(calls["n"], 3)

    def test_backoff_is_capped(self):
        ns = _extract(LINUX, {"_supervise"})
        delays = []

        def always_fail():
            if len(delays) >= 12:
                return          # on arrête après 12 relances pour le test
            raise RuntimeError("boom")

        with patch.object(ns["time"], "sleep", lambda d: delays.append(d)):
            ns["_supervise"]("test", always_fail)
        self.assertEqual(delays[0], 5)
        self.assertLessEqual(max(delays), 300)       # jamais plus de 5 min
        self.assertEqual(delays[-1], 300)


class ServiceTaskXmlTests(unittest.TestCase):
    def setUp(self):
        self.ns = _extract(WINDOWS, {"_service_task_xml"})

    def test_xml_is_well_formed_and_correct(self):
        xml = self.ns["_service_task_xml"](r"C:\Program Files\Heimdall\HeimdallAgent.exe")
        self.assertTrue(xml.startswith('<?xml version="1.0" encoding="UTF-16"?>'))
        root = ET.fromstring(xml.split("?>", 1)[1])
        ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
        self.assertEqual(root.findtext(".//t:Principals/t:Principal/t:UserId", namespaces=ns), "S-1-5-18")
        self.assertEqual(root.findtext(".//t:Principals/t:Principal/t:RunLevel", namespaces=ns), "HighestAvailable")
        self.assertIsNotNone(root.find(".//t:Triggers/t:BootTrigger", ns))
        self.assertEqual(root.findtext(".//t:Settings/t:ExecutionTimeLimit", namespaces=ns), "PT0S")
        self.assertEqual(root.findtext(".//t:Settings/t:RestartOnFailure/t:Count", namespaces=ns), "999")
        self.assertEqual(root.findtext(".//t:Actions/t:Exec/t:Command", namespaces=ns),
                         r"C:\Program Files\Heimdall\HeimdallAgent.exe")
        self.assertEqual(root.findtext(".//t:Actions/t:Exec/t:Arguments", namespaces=ns), "--service")

    def test_special_characters_in_path_are_escaped(self):
        xml = self.ns["_service_task_xml"](r"C:\x & y\a.exe")
        root = ET.fromstring(xml.split("?>", 1)[1])     # ne lève pas : « & » bien échappé
        ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
        self.assertEqual(root.findtext(".//t:Actions/t:Exec/t:Command", namespaces=ns), r"C:\x & y\a.exe")


class InventoryTests(unittest.TestCase):
    """Un gestionnaire de paquets en échec ne doit jamais produire un inventaire
    tronqué : le serveur croirait que les logiciels ont été désinstallés."""
    def setUp(self):
        ns = _extract(LINUX, {"InventoryUnavailable", "_run_package_manager", "get_software_linux"},
                      {"sys": __import__("sys")})
        self.ns = ns

    def fake_run(self, outputs):
        import subprocess

        def run(cmd, **kw):
            name = cmd[0]
            if name not in outputs:
                if name.endswith("python") or name.endswith("python3") or "python" in name:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                raise FileNotFoundError(name)
            rc, out = outputs[name]
            return subprocess.CompletedProcess(cmd, rc, out, "verrou dpkg" if rc else "")
        return run

    def test_dpkg_packages_are_listed(self):
        with patch.object(self.ns["subprocess"], "run", self.fake_run({"dpkg-query": (0, "snapd\t2.66.1+22.04\n")})):
            pkgs = self.ns["get_software_linux"]()
        self.assertEqual(pkgs[0], {"vendor": "snapd", "product": "snapd", "version": "2.66.1+22.04"})

    def test_failing_dpkg_raises_instead_of_returning_a_partial_inventory(self):
        with patch.object(self.ns["subprocess"], "run", self.fake_run({"dpkg-query": (2, "")})):
            with self.assertRaises(self.ns["InventoryUnavailable"]):
                self.ns["get_software_linux"]()

    def test_rpm_is_used_when_dpkg_is_absent(self):
        with patch.object(self.ns["subprocess"], "run", self.fake_run({"rpm": (0, "openssl\t3.0.7\n")})):
            pkgs = self.ns["get_software_linux"]()
        self.assertEqual(pkgs[0]["product"], "openssl")


class WindowsInventoryTests(unittest.TestCase):
    def test_empty_registry_is_reported_as_unavailable(self):
        ns = _extract(WINDOWS, {"InventoryUnavailable", "collect_software"},
                      {"_os_software_entry": lambda: {"product": "Windows 11"},
                       "_registry_software": lambda: [], "_pip_packages": lambda: []})
        with self.assertRaises(ns["InventoryUnavailable"]):
            ns["collect_software"]()


class AgentKeyStorageTests(unittest.TestCase):
    def test_linux_key_is_saved_privately_and_sent(self):
        import configparser, platform, stat, tempfile
        tmp = tempfile.mkdtemp()
        ns = _extract(LINUX, {"_agent_key_path", "_read_agent_key", "_save_agent_key", "_agent_headers"},
                      {"platform": platform})
        ns["_agent_key_path"] = lambda: os.path.join(tmp, "sub", "agent.key")
        cfg = configparser.ConfigParser()
        cfg.read_dict({"main_server": {"token": "t" * 40}})
        self.assertNotIn("x-agent-key", ns["_agent_headers"](cfg))
        self.assertEqual(ns["_agent_headers"](cfg)["x-agent-enroll"], "1")
        self.assertTrue(ns["_save_agent_key"]("cle-secrete"))
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(tmp, "sub", "agent.key")).st_mode), 0o600)
        self.assertEqual(ns["_agent_headers"](cfg)["x-agent-key"], "cle-secrete")

    def test_windows_headers_carry_the_key(self):
        import tempfile
        tmp = tempfile.mkdtemp()
        ns = _extract(WINDOWS, {"_read_agent_key", "_save_agent_key", "_agent_headers"},
                      {"_AGENT_KEY_FILE": os.path.join(tmp, "HeimdallAgent", "agent.key")})
        self.assertEqual(ns["_agent_headers"]("tok"), {"x-agent-token": "tok", "x-agent-enroll": "1"})
        self.assertTrue(ns["_save_agent_key"]("k1"))
        self.assertEqual(ns["_agent_headers"]("tok")["x-agent-key"], "k1")


if __name__ == "__main__":
    unittest.main()
