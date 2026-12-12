"""CLI output selection uses fictional states and a mocked validator only."""
import copy
from contextlib import nullcontext
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
with patch.object(sys, "stdout"):
    import main as cli


class CliOutputFlowTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.root = self.directory / "data"
        self.old_path = self.root / "多机场统一代理.yaml"
        self.new_path = self.directory / "output" / "多机场统一代理-cli-fictional-new-version.yaml"
        self.config = {"sources": [{"id": "fictional", "enabled": True}]}
        self.old_validated = {"config": str(self.old_path),
                              "validation": {"core_parse": True, "revision": "fictional-old"}}
        self.states = {"validated.json": copy.deepcopy(self.old_validated),
                       "generation.json": {"configuration": str(self.new_path)},
                       "nodes.json": [{"source_id": "fictional", "id": "fictional-node"}]}
        self.validation = {"syntax": True, "core_parse": True}
        self.patch(cli, "ROOT", new=self.root)
        self.patch(cli, "lock", return_value=nullcontext())
        self.patch(cli, "settings", return_value=self.config)
        self.patch(cli, "load_json", side_effect=self.load_state)
        self.save = self.patch(cli, "save_json", side_effect=self.save_state)
        self.validator = self.patch(cli, "validate", return_value=self.validation)
        self.output = self.patch(cli, "output")

    def patch(self, target, name, **kwargs):
        patcher = patch.object(target, name, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def load_state(self, path, default):
        return copy.deepcopy(self.states.get(Path(path).name, default))

    def save_state(self, path, value):
        self.states[Path(path).name] = copy.deepcopy(value)

    def run_validate(self, path=None):
        return cli.run(SimpleNamespace(command="validate", path=path, menu_mode=False))

    def test_build_uses_generated_output_path_and_keeps_legacy_yaml(self):
        self.root.mkdir()
        self.old_path.write_bytes(b"# fictional previous trial\n")
        previous = self.old_path.read_bytes(), self.old_path.stat().st_mtime_ns
        self.patch(cli, "original_integrity", return_value={"unchanged": True})
        import generator
        generated = self.patch(generator, "generate", return_value=self.new_path)
        copied = self.patch(cli.shutil, "copy2")

        result = cli.build(self.config)

        generated.assert_called_once_with(self.root, self.config, self.states["nodes.json"])
        self.validator.assert_called_once_with(self.root, self.config, self.new_path)
        self.assertEqual(result["generated"], str(self.new_path))
        self.assertEqual(self.states["validated.json"]["config"], str(self.new_path))
        self.assertEqual((self.old_path.read_bytes(), self.old_path.stat().st_mtime_ns), previous)
        copied.assert_not_called()

    def test_default_validate_promotes_latest_generated_configuration(self):
        self.assertEqual(self.run_validate(), 0)

        self.validator.assert_called_once_with(self.root, self.config, str(self.new_path))
        self.assertEqual(self.states["validated.json"],
                         {"config": str(self.new_path), "validation": self.validation})
        self.output.assert_called_once_with(self.validation)

    def test_validation_exception_preserves_previous_validated_configuration(self):
        self.validator.side_effect = cli.LocalError("core_syntax_rejected")

        self.assertEqual(self.run_validate(), 1)

        self.validator.assert_called_once_with(self.root, self.config, str(self.new_path))
        self.save.assert_not_called()
        self.assertEqual(self.states["validated.json"], self.old_validated)
        self.assertEqual(self.output.call_args.args[0]["error_category"], "core_syntax_rejected")

    def test_unsuccessful_core_result_preserves_previous_validated_configuration(self):
        self.validator.return_value = {"syntax": True, "core_parse": False}

        self.assertEqual(self.run_validate(), 1)

        self.save.assert_not_called()
        self.assertEqual(self.states["validated.json"], self.old_validated)
        self.assertEqual(self.output.call_args.args[0]["error_category"], "core_validation_failed")

    def test_explicit_path_is_validated_and_promoted(self):
        explicit = str(self.directory / "fictional-explicit.yaml")

        self.assertEqual(self.run_validate(explicit), 0)

        self.validator.assert_called_once_with(self.root, self.config, explicit)
        self.assertEqual(self.states["validated.json"],
                         {"config": explicit, "validation": self.validation})

    def test_missing_generation_falls_back_to_previous_validated_configuration(self):
        self.states.pop("generation.json")

        self.assertEqual(self.run_validate(), 0)

        self.validator.assert_called_once_with(self.root, self.config, str(self.old_path))
        self.assertEqual(self.states["validated.json"]["config"], str(self.old_path))

    def test_missing_state_retains_legacy_path_fallback(self):
        self.states.clear()

        self.assertEqual(self.run_validate(), 0)

        self.validator.assert_called_once_with(self.root, self.config, self.old_path)
        self.assertEqual(self.states["validated.json"],
                         {"config": str(self.old_path), "validation": self.validation})


if __name__ == "__main__":
    unittest.main()
