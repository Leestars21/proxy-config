import base64
import copy
import json
import pathlib
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler,HTTPServer

import yaml

sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from node_engine import normalize_source
from sources import parse_payload,update_sources


def proxy(name='Japan 01',server='jp.example.invalid',password='fictional-password'):
    return {'name':name,'type':'trojan','server':server,'port':443,'password':password,'udp':True}


def source(sid='test'):
    return {'id':sid,'name':'Fictional Airport','enabled':True,'kind':'file','path':''}


class EngineTests(unittest.TestCase):
    def test_rename_preserves_id_name_and_mapping(self):
        old,_=normalize_source(source(),{'proxies':[proxy()]},[],{})
        new,_=normalize_source(source(),{'proxies':[proxy('Japan new label')]},old,{})
        self.assertEqual(old[0]['id'],new[0]['id'])
        self.assertEqual(old[0]['name'],new[0]['name'])
        self.assertIn('Japan 01',new[0]['aliases'])
        self.assertEqual(new[0]['original_name'],'Japan new label')

    def test_parameters_change_reinvalidates_verification(self):
        old,_=normalize_source(source(),{'proxies':[proxy()]},[],{})
        old[0]['verification']={'exit_region':'JP','chain_compatible':True}
        new,_=normalize_source(source(),{'proxies':[proxy(password='fictional-rotated')]},old,{})
        self.assertEqual(old[0]['id'],new[0]['id'])
        self.assertNotEqual(old[0]['connection_hash'],new[0]['connection_hash'])
        self.assertEqual({},new[0]['verification'])
        self.assertTrue(new[0]['connection_changed'])

    def test_added_second_credential_does_not_reuse_existing_identity(self):
        old,_=normalize_source(source(),{'proxies':[proxy()]},[],{})
        data={'proxies':[proxy('Japan added account',password='fictional-second-account'),proxy('Japan existing')]}
        new,_=normalize_source(source(),data,old,{})
        self.assertEqual(len({r['id'] for r in new}),2)
        self.assertEqual(new[1]['id'],old[0]['id'])
        self.assertEqual(len({r['name'] for r in new}),2)

    def test_manual_classification_survives_subscription_rename(self):
        old,_=normalize_source(source(),{'proxies':[proxy('ambiguous')]},[],{})
        settings={'overrides':{old[0]['id']:{'region':'JP','front':False,'chain':False}}}
        new,_=normalize_source(source(),{'proxies':[proxy('different label')]},old,settings)
        self.assertEqual(new[0]['region'],'JP')
        self.assertFalse(new[0]['front'])
        self.assertFalse(new[0]['chain'])
        self.assertFalse(new[0]['region_evidence']['verified'])

    def test_protocol_from_fields_and_claims_unverified(self):
        p=proxy('Japan VLESS static residential')
        records,_=normalize_source(source(),{'proxies':[p]},[],{})
        self.assertEqual(records[0]['protocol'],'Trojan')
        self.assertTrue(records[0]['attributes'])
        self.assertTrue(all(not a['verified'] for a in records[0]['attributes']))
        self.assertEqual(records[0]['exit_region']['value'],'UNKNOWN')

    def test_notice_and_duplicate_exclusion(self):
        records,excluded=normalize_source(source(),{'proxies':[proxy(),proxy('Japan duplicate'),proxy('剩余流量：99 GB'),proxy('Please Use FLClash')]},[],{})
        self.assertEqual(len(records),1)
        self.assertEqual(len(excluded),3)
        self.assertIn('duplicate_connection',{r['reason'] for r in excluded})

    def test_inherited_dialer_not_front_or_single(self):
        p=proxy();p['dialer-proxy']='old selector'
        records,_=normalize_source(source(),{'proxies':[p]},[],{})
        self.assertFalse(records[0]['single'])
        self.assertFalse(records[0]['front'])
        self.assertFalse(records[0]['chain'])
        self.assertEqual(records[0]['proxy']['dialer-proxy'],'old selector')

    def test_verified_exit_mismatch_stays_retestable_but_blocks_generation(self):
        old,_=normalize_source(source(),{'proxies':[proxy()]},[],{})
        old[0]['verification']={'exit_region':'US'}
        records,_=normalize_source(source(),{'proxies':[proxy()]},old,{})
        self.assertTrue(records[0]['chain'])
        from generator import _chain_allowed
        self.assertFalse(_chain_allowed(records[0], 'JP'))

    def test_candidate_kept_for_exit_verification(self):
        settings={'require_verified_exit':True}
        old,_=normalize_source(source(),{'proxies':[proxy()]},[],settings)
        self.assertTrue(old[0]['chain'])
        self.assertEqual(old[0]['exit_region']['value'],'UNKNOWN')
        self.assertFalse(old[0]['exit_region']['verified'])
        old[0]['verification']={'exit_region':'JP','chain_compatible':True}
        records,_=normalize_source(source(),{'proxies':[proxy()]},old,settings)
        self.assertTrue(records[0]['chain'])

    def test_uri_and_base64_adaptation(self):
        raw='vless://fictional-uuid@jp.example.invalid:443?security=tls&sni=example.invalid&type=ws&path=%2Fproxy#Japan'
        for text in (raw,base64.b64encode(raw.encode()).decode()):
            data=parse_payload(text)
            self.assertEqual(data['proxies'][0]['type'],'vless')
            self.assertEqual(data['proxies'][0]['ws-opts']['path'],'/proxy')
        sscred=base64.urlsafe_b64encode(b'aes-128-gcm:fictional-password').decode().rstrip('=')
        self.assertEqual(parse_payload('ss://'+sscred+'@sg.example.invalid:443#Singapore')['proxies'][0]['type'],'ss')
        vm={'ps':'Japan','add':'jp.example.invalid','port':'443','id':'fictional-uuid','net':'ws','path':'/x','tls':'tls'}
        self.assertEqual(parse_payload('vmess://'+base64.b64encode(json.dumps(vm).encode()).decode())['proxies'][0]['type'],'vmess')

    def test_compact_name_migration_keeps_identity_and_stays_stable_on_rename(self):
        first,_=normalize_source(source(),{'proxies':[proxy('Japan 住宅 x2 '+('long '*20))]},[],{})
        config={'display':{'compact_names':True}}
        compact,_=normalize_source(source(),{'proxies':[proxy(first[0]['original_name'])]},first,config)
        self.assertEqual(first[0]['id'],compact[0]['id'])
        self.assertLess(len(compact[0]['name']),len(first[0]['name']))
        self.assertIn(first[0]['name'],compact[0]['previous_normalized_names'])
        self.assertTrue(compact[0]['attributes'])
        renamed,_=normalize_source(source(),{'proxies':[proxy('Japan renamed')]},compact,config)
        self.assertEqual(compact[0]['name'],renamed[0]['name'])
        self.assertEqual(compact[0]['id'],renamed[0]['id'])

    def test_successful_deletion_addition_and_disabled_reenable(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);file=root/'fictional.yaml'
            s=source();s['path']=str(file);settings={'sources':[s]}
            file.write_text(yaml.safe_dump({'proxies':[proxy(),proxy('US 02','us.example.invalid')]}),encoding='utf-8')
            self.assertEqual(update_sources(root,settings,fetch=False)['nodes'],2)
            file.write_text(yaml.safe_dump({'proxies':[proxy('Japan renamed'),proxy('Singapore new','sg.example.invalid')]}),encoding='utf-8')
            result=update_sources(root,settings,fetch=False)
            self.assertEqual(result['sources'][0]['changes']['added'],1)
            self.assertEqual(result['sources'][0]['changes']['deleted'],1)
            s['enabled']=False
            self.assertEqual(update_sources(root,settings,fetch=False)['nodes'],0)
            s['enabled']=True
            self.assertEqual(update_sources(root,settings,fetch=False)['nodes'],2)

    def test_independent_source_failure_preserves_lkg(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);settings={'sources':[]}
            for sid in ['one','two']:
                f=root/(sid+'.yaml');f.write_text(yaml.safe_dump({'proxies':[proxy(server=sid+'.example.invalid')]}),encoding='utf-8')
                s=source(sid);s['path']=str(f);settings['sources'].append(s)
            update_sources(root,settings,fetch=False)
            cache=(root/'cache'/'one.yaml').read_bytes()
            pathlib.Path(settings['sources'][0]['path']).write_text('invalid payload',encoding='utf-8')
            result=update_sources(root,settings,fetch=False)
            self.assertEqual(result['nodes'],2)
            self.assertEqual(result['sources'][0]['status'],'stale')
            self.assertEqual(result['sources'][1]['status'],'ok')
            self.assertEqual((root/'cache'/'one.yaml').read_bytes(),cache)

    def test_core_validator_failure_preserves_prior_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);file=root/'fictional.yaml';s=source();s['path']=str(file)
            settings={'sources':[s]}
            file.write_text(yaml.safe_dump({'proxies':[proxy()]}),encoding='utf-8')
            update_sources(root,settings,fetch=False)
            previous=(root/'cache'/'test.yaml').read_bytes()
            file.write_text(yaml.safe_dump({'proxies':[proxy(password='fictional-new')]}),encoding='utf-8')
            result=update_sources(root,settings,fetch=False,validator=lambda s,p,n:False)
            self.assertEqual(result['sources'][0]['error'],'core_source_rejected')
            self.assertEqual((root/'cache'/'test.yaml').read_bytes(),previous)

    def test_remote_http_failure_does_not_replace_cache(self):
        class Handler(BaseHTTPRequestHandler):
            fail=False
            def log_message(self,*args):pass
            def do_GET(self):
                if self.fail:
                    self.send_response(503);self.end_headers();return
                self.send_response(200);self.end_headers()
                self.wfile.write(yaml.safe_dump({'proxies':[proxy()]}).encode())
        server=HTTPServer(('127.0.0.1',0),Handler)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory);s=source();s['kind']='url';s['url']=f'http://127.0.0.1:{server.server_port}/fictional'
                settings={'sources':[s]}
                self.assertEqual(update_sources(root,settings,fetch=True)['nodes'],1)
                cache=(root/'cache'/'test.yaml').read_bytes();Handler.fail=True
                result=update_sources(root,settings,fetch=True)
                self.assertEqual(result['sources'][0]['error'],'http_503')
                self.assertTrue(result['sources'][0]['using_last_valid'])
                self.assertEqual((root/'cache'/'test.yaml').read_bytes(),cache)
        finally:
            server.shutdown();server.server_close();thread.join()

    def test_new_source_automatic_discovery_and_cross_source_duplicates(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);settings={'sources':[]}
            for sid in ['one','two']:
                f=root/(sid+'.yaml');f.write_text(yaml.safe_dump({'proxies':[proxy()]}),encoding='utf-8')
                s=source(sid);s['path']=str(f);settings['sources'].append(s)
                result=update_sources(root,settings,fetch=False)
            self.assertEqual(result['nodes'],2)
            self.assertEqual(result['unique_connections'],1)
            nodes=json.loads((root/'state'/'nodes.json').read_text(encoding='utf-8'))
            self.assertEqual(sum('duplicate_of' in n for n in nodes),1)


if __name__=='__main__':
    unittest.main()
