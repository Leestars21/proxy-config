"""Region and notice regressions use fictional labels and endpoints only."""
import copy
from pathlib import Path
import re
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from node_engine import (
    DEFAULT_EXCLUSIONS, DEFAULT_REGIONS, LEGACY_DEFAULT_EXCLUSIONS,
    classification_exclusions, classification_regions, classify_region, normalize_source,
)


def node(name, port=1080):
    return {'name': name, 'type': 'socks5', 'server': '192.0.2.1', 'port': port}


SOURCE = {'id': 'fictional-region', 'name': 'Fictional region airport'}


class RegionClassificationTests(unittest.TestCase):
    def test_japan_names_with_numbered_and_full_width_labels(self):
        names = ['JP', 'jp', 'JP01', 'JP-01', '[JP]', 'JP_日本', 'Japan01',
                 'Japan 01', 'Japan_01', 'Tokyo01', '专线JP01', '日本01',
                 '东京', '東京', '大阪', '埼玉', 'Saitama01', 'Kyoto_01',
                 '京都', '名古屋', '福冈', '福岡', '札幌', 'Kobe01',
                 'Yokohama01', 'Hiroshima01', 'Sendai01', 'Nara01', 'Okinawa01',
                 '🇯🇵', 'ＪＰ０１', 'Ｊａｐａｎ＿０１']
        for name in names:
            with self.subTest(name=name):
                self.assertEqual(classify_region(name, {}), ('JP', ['JP']))

    def test_other_regions_share_numbered_tag_boundaries(self):
        for name, expected in [('US01', 'US'), ('USA_02', 'US'), ('SG03', 'SG'),
                               ('Singapore01', 'SG'), ('HK01', 'HK'),
                               ('Hong Kong02', 'HK'), ('TW01', 'TW'),
                               ('Taipei01', 'TW'), ('KR01', 'KR'), ('Seoul01', 'KR'),
                               ('DE01', 'EU'), ('Canada01', 'OTHER')]:
            with self.subTest(name=name):
                self.assertEqual(classify_region(name, {})[0], expected)

    def test_region_tokens_do_not_match_inside_english_words(self):
        for name in ['jupiter', 'jpservice', 'japanservice', 'myjapan', 'tokyology',
                     'usability', 'sgoffice', 'japan01service', 'ＪＰｓｅｒｖｉｃｅ']:
            with self.subTest(name=name):
                self.assertEqual(classify_region(name, {})[0], 'UNKNOWN')

    def test_multiword_regions_match_locally_and_in_raw_provider_patterns(self):
        for name, expected in [('Hong Kong new', 'HK'), ('HongKong', 'HK'),
                               ('Hong  Kong01', 'HK'), ('Hong\tKong01', 'HK'),
                               ('Ｈｏｎｇ Ｋｏｎｇ０１', 'HK'),
                               ('United States01', 'US'), ('United  States', 'US'),
                               ('Los Angeles01', 'US'), ('Los  Angeles', 'US'),
                               ('San Jose01', 'US')]:
            with self.subTest(name=name):
                self.assertEqual(classify_region(name, {})[0], expected)
                self.assertTrue(any(re.search(pattern, name) for pattern in DEFAULT_REGIONS[expected]))

    def test_dynamic_patterns_match_raw_full_width_tags_and_reject_words(self):
        patterns = DEFAULT_REGIONS['JP']
        self.assertTrue(any(re.search(pattern, 'ＪＰ０１') for pattern in patterns))
        self.assertTrue(any(re.search(pattern, 'Ｊａｐａｎ＿０１') for pattern in patterns))
        self.assertFalse(any(re.search(pattern, 'ＪＰｓｅｒｖｉｃｅ') for pattern in patterns))
        self.assertFalse(any(re.search(pattern, 'JPｓｅｒｖｉｃｅ') for pattern in patterns))

    def test_multiple_regions_remain_unknown(self):
        for name, expected in [('日本转美国', ['JP', 'US']),
                               ('日本经香港', ['JP', 'HK']), ('JP_US', ['JP', 'US'])]:
            with self.subTest(name=name):
                self.assertEqual(classify_region(name, {}), ('UNKNOWN', expected))

    def test_custom_regions_extend_defaults_and_replace_is_explicit(self):
        settings = {'classification': {'regions': {'JP': [r'Fictional Japan Alias']}}}
        for name in ['JP01', 'Japan', '日本', 'Fictional Japan Alias']:
            self.assertEqual(classify_region(name, settings)[0], 'JP')
        self.assertEqual(classify_region('SG01', settings)[0], 'SG')
        replace = {'classification': {'regions_mode': 'replace', 'regions': {'JP': ['日本']}}}
        self.assertEqual(classify_region('日本', replace)[0], 'JP')
        self.assertEqual(classify_region('Japan', replace)[0], 'UNKNOWN')
        self.assertEqual(classify_region('SG01', replace)[0], 'UNKNOWN')
        regions = classification_regions(settings)
        regions['JP'].append('caller change')
        self.assertNotIn('caller change', DEFAULT_REGIONS['JP'])
        self.assertNotIn('caller change', settings['classification']['regions']['JP'])

    def test_normalization_keeps_original_labels_and_connection_fields(self):
        original = node('Ｊａｐａｎ＿０１')
        original['sni'] = 'fictional.example.invalid'
        before = copy.deepcopy(original)
        records, excluded = normalize_source(SOURCE, {'proxies': [original]}, [], {})
        self.assertEqual(excluded, [])
        self.assertEqual(original, before)
        self.assertEqual(records[0]['original_name'], before['name'])
        self.assertEqual(records[0]['region'], 'JP')
        self.assertEqual({k: v for k, v in records[0]['proxy'].items() if k != 'name'},
                         {k: v for k, v in before.items() if k != 'name'})

    def test_duplicate_aliases_have_order_independent_region_evidence(self):
        results = []
        for names in [['普通线路01', 'Japan01'], ['Japan01', '普通线路01']]:
            records, excluded = normalize_source(SOURCE, {'proxies': [node(n) for n in names]}, [], {})
            self.assertEqual(len(records), 1)
            self.assertEqual([row['reason'] for row in excluded], ['duplicate_connection'])
            self.assertEqual(records[0]['region'], 'JP')
            self.assertEqual(records[0]['region_evidence']['matches'], ['JP'])
            self.assertEqual(set([records[0]['original_name']] + records[0]['aliases']), set(names))
            results.append(records[0])
        self.assertEqual(results[0]['id'], results[1]['id'])
        self.assertEqual(results[0]['connection_hash'], results[1]['connection_hash'])

    def test_duplicate_alias_conflicts_and_manual_region_priority(self):
        for names in [['Japan01', 'US01'], ['US01', 'Japan01']]:
            records, _ = normalize_source(SOURCE, {'proxies': [node(n) for n in names]}, [], {})
            self.assertEqual(records[0]['region'], 'UNKNOWN')
            self.assertFalse(records[0]['chain'])
            self.assertEqual(records[0]['region_evidence']['matches'], ['JP', 'US'])
            settings = {'overrides': {records[0]['id']: {'region': 'JP'}}}
            overridden, _ = normalize_source(SOURCE, {'proxies': [node(n) for n in names]}, records, settings)
            self.assertEqual(overridden[0]['id'], records[0]['id'])
            self.assertEqual(overridden[0]['region'], 'JP')
            self.assertEqual(overridden[0]['region_evidence']['kind'], 'manual_override')
            self.assertFalse(overridden[0]['region_evidence']['verified'])

    def test_previous_aliases_and_ids_survive_refresh(self):
        initial, _ = normalize_source(SOURCE, {'proxies': [node('普通线路01'), node('Japan01')]}, [], {})
        refreshed, _ = normalize_source(SOURCE, {'proxies': [node('普通线路01')]}, initial, {})
        self.assertEqual(refreshed[0]['region'], 'JP')
        self.assertIn('Japan01', refreshed[0]['aliases'])
        self.assertEqual(refreshed[0]['id'], initial[0]['id'])
        self.assertEqual(refreshed[0]['name'], initial[0]['name'])

    def test_large_subscription_keeps_every_valid_unique_connection(self):
        proxies = [node('JP' + str(index), 10000 + index) for index in range(150)]
        records, excluded = normalize_source(SOURCE, {'proxies': proxies}, [], {})
        self.assertEqual(len(records), 150)
        self.assertEqual(len({record['id'] for record in records}), 150)
        self.assertEqual(excluded, [])
        self.assertTrue(all(record['region'] == 'JP' for record in records))
        self.assertEqual(records[-1]['original_name'], 'JP149')


class NoticeExclusionTests(unittest.TestCase):
    def test_weak_keywords_do_not_delete_valid_nodes(self):
        for name in ['日本 官网推荐01', '日本 公告线路01', 'Japan expired-route']:
            with self.subTest(name=name):
                records, excluded = normalize_source(SOURCE, {'proxies': [node(name)]}, [], {})
                self.assertEqual(len(records), 1)
                self.assertEqual(excluded, [])

    def test_clear_subscription_notices_are_still_excluded(self):
        for name in ['剩余流量：100 GB', '套餐到期：2027-01-01', '公告：订阅地址已更新',
                     '官网：https://example.invalid', '【公告】服务维护', 'Please Use FLClash',
                     'Subscription expired', 'Expired: please renew', 'remaining traffic 100 GB']:
            with self.subTest(name=name):
                records, excluded = normalize_source(SOURCE, {'proxies': [node(name)]}, [], {})
                self.assertEqual(records, [])
                self.assertEqual([row['reason'] for row in excluded], ['subscription_notice'])

    def test_legacy_defaults_are_tightened_but_custom_exclusions_are_preserved(self):
        settings = {'classification': {'exclude_patterns': copy.deepcopy(LEGACY_DEFAULT_EXCLUSIONS)}}
        self.assertEqual(classification_exclusions(settings), DEFAULT_EXCLUSIONS)
        records, excluded = normalize_source(SOURCE, {'proxies': [node('日本 官网推荐01')]}, [], settings)
        self.assertEqual(len(records), 1)
        self.assertEqual(excluded, [])
        custom = {'classification': {'exclude_patterns': ['官网']}}
        self.assertEqual(classification_exclusions(custom), ['官网'])
        records, excluded = normalize_source(SOURCE, {'proxies': [node('日本 官网推荐01')]}, [], custom)
        self.assertEqual(records, [])
        self.assertEqual(excluded[0]['reason'], 'subscription_notice')


if __name__ == '__main__':
    unittest.main()
