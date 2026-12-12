"""Independent synthetic workflow and all-page Tk construction checks."""
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from proxy_config.compiler import compile_workspace, matching_nodes
from proxy_config.model import default_workspace, group
from proxy_config.source_manager import add_source, edit_source, update_sources
from proxy_config.storage import Vault


def node(name, address):
    return {"name": name, "type": "ss", "server": address, "port": 443,
            "cipher": "aes-128-gcm", "password": "fictional-workflow-password"}


class WorkflowTests(unittest.TestCase):
    def test_default_export_uses_project_output_and_explicit_directory_is_preserved(self):
        from proxy_config.controller import Controller
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            for marker in (project / "templates" / "rules.json", project / "proxy_config" / "controller.py"):
                marker.parent.mkdir(parents=True, exist_ok=True)
                marker.write_text("", encoding="utf-8")
            controller = Controller(project / "data" / "proxy-config", demo=True)
            valid = {"structural_ok": True, "core_ok": True, "errors": []}
            with patch("proxy_config.controller.validate_bundle", return_value=valid), \
                 patch("proxy_config.adapters.validate_bundle", return_value=valid), \
                 patch("proxy_config.adapters.installed_cores", return_value={}):
                controller.prepare()
                default = Path(controller.export()["config_to_import"])
                chosen = Path(controller.export(project / "chosen-directory")["config_to_import"])
            self.assertEqual(default.parent, project / "output")
            self.assertRegex(default.name, r"^Proxy Config-python-mihomo-[a-f0-9]{12}\.yaml$")
            self.assertEqual(chosen.parent, project / "chosen-directory")
            self.assertEqual(default.read_bytes(), chosen.read_bytes())

    def test_isolated_workspace_default_does_not_use_real_source_output(self):
        from proxy_config.controller import Controller
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "isolated-data"
            controller = Controller(root, demo=True)
            self.assertEqual(controller.default_output_directory(), root / "output")

    def test_frozen_default_output_is_next_to_executable(self):
        from proxy_config.controller import Controller
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            controller = Controller(root / "isolated-data", demo=True)
            executable = root / "standalone" / "ProxyConfig.exe"
            with patch("proxy_config.controller.sys.frozen", True, create=True), \
                 patch("proxy_config.controller.sys.executable", str(executable)):
                self.assertEqual(controller.default_output_directory(), executable.parent / "output")

    def test_frozen_executable_inside_project_dist_uses_project_output(self):
        from proxy_config.controller import Controller
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "fictional-project"
            for marker in (project / "templates" / "rules.json", project / "proxy_config" / "controller.py"):
                marker.parent.mkdir(parents=True, exist_ok=True)
                marker.write_text("", encoding="utf-8")
            controller = Controller(root / "external-data", demo=True)
            executable = project / "dist" / "ProxyConfig" / "ProxyConfig.exe"
            with patch("proxy_config.controller.sys.frozen", True, create=True), \
                 patch("proxy_config.controller.sys.executable", str(executable)):
                self.assertEqual(controller.default_output_directory(), project / "output")

    def test_default_ui_export_does_not_prompt_for_a_directory(self):
        from proxy_config.app import App
        controller = SimpleNamespace(export=Mock())
        app = SimpleNamespace(controller=controller, background=Mock(), report=Mock())
        with patch("proxy_config.app.filedialog.askdirectory") as chooser:
            App.export_dialog(app)
        chooser.assert_not_called()
        work, _ = app.background.call_args.args
        work()
        controller.export.assert_called_once_with()

    def test_other_directory_ui_entry_passes_the_explicit_destination(self):
        from proxy_config.app import App
        with tempfile.TemporaryDirectory() as directory:
            controller = SimpleNamespace(export=Mock(), default_output_directory=Mock(return_value=Path(directory) / "output"))
            app = SimpleNamespace(controller=controller, background=Mock(), report=Mock())
            chosen = str(Path(directory) / "chosen-directory")
            with patch("proxy_config.app.filedialog.askdirectory", return_value=chosen):
                App.choose_export_directory(app)
            work, _ = app.background.call_args.args
            work()
            controller.export.assert_called_once_with(chosen)

    def test_edit_after_generation_blocks_stale_export_and_history(self):
        from proxy_config.controller import Controller
        with tempfile.TemporaryDirectory() as directory:
            controller = Controller(directory, demo=True)
            with patch("proxy_config.controller.validate_bundle", return_value={"core_ok": True, "synthetic": True}):
                controller.prepare()
            controller.workspace["groups"][0]["name"] = "生成之后修改的名称"
            for action in (lambda: controller.export(Path(directory) / "export"), controller.commit):
                with self.assertRaisesRegex(ValueError, "configuration_changed_generate_again"):
                    action()
            self.assertFalse((Path(directory) / "export").exists())
            self.assertFalse((Path(directory) / "history").exists())

    def test_fixed_dynamic_generation_update_and_encrypted_reload(self):
        state = default_workspace()
        source_id = add_source(state, {"name": "虚构流程机场", "kind": "node", "payload": {
            "proxies": [node("日本固定", "fixed.example.invalid"), node("美国节点", "us.example.invalid")]}})
        update_sources(state)
        chosen = next(record for record in state["records"] if record["region"] == "JP")
        fixed = group("固定出口", mode="fixed", node_ids=[chosen["id"]])
        dynamic = group("日本动态池", filter={"regions": ["JP"]})
        state["groups"].extend([fixed, dynamic])
        state["businesses"][0]["policy"] = "固定出口"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = compile_workspace(state, root / "before")
            self.assertTrue(Path(first["config_path"]).is_file())
            edit_source(state, source_id, {"payload": {"proxies": [
                node("日本固定改名", "fixed.example.invalid"), node("日本新增", "new.example.invalid")]}})
            changes = update_sources(state)["sources"][0]["changes"]
            self.assertEqual(1, changes["added"])
            self.assertEqual(1, changes["deleted"])
            self.assertEqual(1, len(matching_nodes(state, fixed)))
            self.assertEqual(2, len(matching_nodes(state, dynamic)))
            second = compile_workspace(state, root / "after")
            self.assertNotEqual(first["fingerprint"], second["fingerprint"])
            self.assertEqual("固定出口", state["businesses"][0]["policy"])
            if os.name == "nt":
                vault = Vault(root / "private")
                vault.save(state)
                restored = vault.load()
                self.assertEqual([chosen["id"]], restored["groups"][-2]["node_ids"])
                self.assertEqual("固定出口", restored["businesses"][0]["policy"])
                self.assertNotIn(b"fictional-workflow-password", vault.path.read_bytes())

    @unittest.skipUnless(os.name == "nt", "Windows Tk page traversal")
    def test_every_tk_page_builds_with_synthetic_demo(self):
        from proxy_config.app import App, PAGES
        with tempfile.TemporaryDirectory() as directory:
            app = App(directory, demo=True)
            app.withdraw()
            try:
                for page in PAGES:
                    app.show(page)
                    app.update_idletasks()
                    self.assertGreater(len(app.body.winfo_children()), 0, page)
                self.assertEqual(6, len(app.state["records"]))
                self.assertFalse((Path(directory) / "workspace.dat").exists())
            finally:
                app.destroy()


if __name__ == "__main__":
    unittest.main()
