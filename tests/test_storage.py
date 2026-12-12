"""Directory separation tests using only a mock config and temporary data."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

PROJECT=Path(__file__).resolve().parents[1]

class StorageTests(unittest.TestCase):
    def load_main(self,data):
        spec=importlib.util.spec_from_file_location('relocated_main_test',PROJECT/'main.py')
        module=importlib.util.module_from_spec(spec)
        with patch.dict(os.environ,{'FLCLASH_UNIFIED_DATA_DIR':str(data)}):
            spec.loader.exec_module(module)
        return module

    def test_code_move_does_not_move_private_data(self):
        with tempfile.TemporaryDirectory() as directory:
            data=Path(directory)/'private-data'
            main=self.load_main(data)
            self.assertEqual(main.CODE_ROOT,PROJECT)
            self.assertEqual(main.ROOT,data.resolve())
            with main.lock():
                self.assertTrue((data/'runtime.lock').exists())
            self.assertFalse((PROJECT/'runtime.lock').exists())

    def test_default_templates_follow_code_without_rewriting_private_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            main=self.load_main(Path(directory))
            fake={'base':'C:/PrivateExample/base.yaml','reference_rules':'C:/PrivateExample/reference.yaml'}
            with patch.object(main,'initialize_settings',return_value=fake) as initializer:
                config=main.settings()
            initializer.assert_called_once_with(main.ROOT,main.APP)
            self.assertEqual(config['templates']['policy'],str(PROJECT/'templates'/'policy.json'))
            self.assertEqual(config['templates']['rules'],str(PROJECT/'templates'/'rules.json'))
            self.assertEqual(config['base'],fake['base'])
            self.assertEqual(config['reference_rules'],fake['reference_rules'])

    def test_explicit_template_override_survives_code_move(self):
        with tempfile.TemporaryDirectory() as directory:
            main=self.load_main(Path(directory))
            fake={'templates':{'policy':'C:/PrivateExample/custom-policy.json'}}
            with patch.object(main,'initialize_settings',return_value=fake):
                config=main.settings()
            self.assertEqual(config['templates']['policy'],'C:/PrivateExample/custom-policy.json')

    def test_default_data_directory_follows_project(self):
        spec=importlib.util.spec_from_file_location('default_main_storage_test',PROJECT/'main.py')
        module=importlib.util.module_from_spec(spec)
        with patch.dict(os.environ,{'USERPROFILE':r'C:\FictionalUser'},clear=True):
            spec.loader.exec_module(module)
        self.assertEqual(module.ROOT,(PROJECT/'data').resolve())

if __name__=='__main__':unittest.main()
