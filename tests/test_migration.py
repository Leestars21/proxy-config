"""Migration regression checks using fictional data in temporary directories."""
import json
from pathlib import Path
import tempfile
import unittest

import yaml

from migrate_data import MigrationError, inventory, migrate


class MigrationTests(unittest.TestCase):
    def fixture(self, source):
        provider = source/'generated'/'fictional-version'/'providers'/'fictional.yaml'
        provider.parent.mkdir(parents=True)
        provider.write_text(yaml.safe_dump({'proxies':[{'name':'fictional-node',
            'type':'socks5','server':'proxy.example.invalid','port':1080,
            'password':str(source/'fictional-credential'),
            'ws-opts':{'path':str(source/'fictional-transport-path')}}]}),encoding='utf-8')
        config = provider.parent.parent/'fictional.yaml'
        data = {'proxy-providers':{'fictional':{'type':'file','path':str(provider)}},
                'rules':['MATCH,REJECT']}
        config.write_text(yaml.safe_dump(data),encoding='utf-8')
        (source/'base.yaml').write_text('mode: rule\n',encoding='utf-8')
        (source/'settings.json').write_text(json.dumps({'base':str(source/'base.yaml'),
            'sources':[{'id':'fictional','name':str(source/'display-name'),
                        'url':'https://subscription.example.invalid/fictional'}]}),encoding='utf-8')
        initial = source/'backups'/'initial-fictional'
        original = initial/'flclash'/'profiles'/'fictional.yaml'
        original.parent.mkdir(parents=True)
        original.write_text(yaml.safe_dump(data),encoding='utf-8')
        (initial/'original-yaml-hashes.json').write_text('{}',encoding='utf-8')
        (source/'initial-backup.txt').write_text(str(initial),encoding='utf-8')
        apply = source/'backups'/'apply-fictional'
        apply.mkdir()
        (apply/'profile.yaml').write_text(yaml.safe_dump(data),encoding='utf-8')
        (apply/'restore.json').write_text(json.dumps({'profile_id':'fictional',
            'target':'C:/FictionalFlClash/profiles/fictional.yaml'}),encoding='utf-8')
        state = source/'state'
        state.mkdir()
        (state/'validated.json').write_text(json.dumps({'config':str(config)}),encoding='utf-8')
        (state/'deployment.json').write_text(json.dumps({'config':str(config),'backup':str(apply)}),encoding='utf-8')
        return original.read_bytes()

    def test_migrate_preserves_credentials_and_original_snapshots(self):
        with tempfile.TemporaryDirectory() as directory:
            source=Path(directory)/'legacy';source.mkdir()
            target=Path(directory)/'project'/'data'
            original=self.fixture(source)
            report=migrate(source,target,delete_old_backups=True)
            self.assertTrue(report['old_backups_deleted'])
            self.assertFalse((source/'backups').exists())
            self.assertTrue((source/'settings.json').exists())
            self.assertEqual((target/'backups'/'initial-fictional'/'flclash'/'profiles'/'fictional.yaml').read_bytes(),original)
            settings=json.loads((target/'settings.json').read_text(encoding='utf-8'))
            self.assertEqual(settings['base'],str(target/'base.yaml'))
            self.assertEqual(settings['sources'][0]['name'],str(source/'display-name'))
            payload=yaml.safe_load((target/'generated'/'fictional-version'/'providers'/'fictional.yaml').read_text(encoding='utf-8'))
            self.assertEqual(payload['proxies'][0]['password'],str(source/'fictional-credential'))
            self.assertEqual(payload['proxies'][0]['ws-opts']['path'],str(source/'fictional-transport-path'))
            profile=yaml.safe_load((target/'backups'/'apply-fictional'/'profile.yaml').read_text(encoding='utf-8'))
            self.assertEqual(profile['proxy-providers']['fictional']['path'],str(target/'generated'/'fictional-version'/'providers'/'fictional.yaml'))
            self.assertTrue(report['references']['initial_backup_valid'])
            self.assertTrue(report['references']['validated_version_valid'])

    def test_check_only_does_not_copy_delete_or_create_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            source=Path(directory)/'legacy';source.mkdir()
            target=Path(directory)/'data'
            self.fixture(source)
            before=inventory(source)
            report=migrate(source,target,delete_old_backups=True,check_only=True)
            self.assertTrue(report['check_only'])
            self.assertEqual(inventory(source),before)
            self.assertFalse(target.exists())
            self.assertFalse((source/'runtime.lock').exists())

    def test_conflicting_destination_stops_before_deleting_backups(self):
        with tempfile.TemporaryDirectory() as directory:
            source=Path(directory)/'legacy';source.mkdir()
            target=Path(directory)/'data';target.mkdir()
            self.fixture(source)
            (target/'settings.json').write_text('{}',encoding='utf-8')
            with self.assertRaisesRegex(MigrationError,'destination_content_differs'):
                migrate(source,target,delete_old_backups=True)
            self.assertTrue((source/'backups').exists())

    def test_missing_provider_stops_before_promotion_and_deletion(self):
        with tempfile.TemporaryDirectory() as directory:
            source=Path(directory)/'legacy';source.mkdir()
            target=Path(directory)/'data'
            self.fixture(source)
            (source/'generated'/'fictional-version'/'providers'/'fictional.yaml').unlink()
            with self.assertRaisesRegex(MigrationError,'missing_provider_reference'):
                migrate(source,target,delete_old_backups=True)
            self.assertFalse(target.exists())
            self.assertTrue((source/'backups').exists())

    def test_overlapping_directories_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            source=Path(directory)
            with self.assertRaisesRegex(MigrationError,'source_destination_overlap'):
                migrate(source,source/'data')

    def test_completed_copy_can_be_rechecked_without_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            source=Path(directory)/'legacy';source.mkdir()
            target=Path(directory)/'data'
            self.fixture(source)
            migrate(source,target)
            report=migrate(source,target,delete_old_backups=True)
            self.assertTrue(report['already_migrated'])
            self.assertTrue(report['old_backups_deleted'])


if __name__=='__main__':
    unittest.main()
