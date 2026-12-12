"""On-device real network checks; models receive only redacted summaries."""
from concurrent.futures import ThreadPoolExecutor
import copy
import hashlib
import json
from pathlib import Path
import time
from urllib.parse import quote
import requests
import yaml
from client import Core, LocalError, isolated_config, original_integrity
from generator import generate
from sources import load_json, save_json

TRACE='https://www.cloudflare.com/cdn-cgi/trace'

def safe_api(data,method,path,payload=None,timeout=15):
    session=requests.Session();session.trust_env=False
    try:
        response=session.request(method,'http://'+data['external-controller']+path,
                   json=payload,headers={'Authorization':'Bearer '+data['secret']},timeout=timeout)
        response.raise_for_status()
        return response.json() if response.content else None
    finally:session.close()

def trace_http(port,timeout=15):
    session=requests.Session();session.trust_env=False
    session.proxies={'http':f'http://127.0.0.1:{port}','https':f'http://127.0.0.1:{port}'}
    try:
        response=session.get(TRACE,timeout=timeout)
        response.raise_for_status()
        values=dict(line.split('=',1) for line in response.text.splitlines() if '=' in line)
        if 'ip' not in values or 'loc' not in values:raise LocalError('trace_invalid_response')
        return values
    finally:session.close()

def request_site(port,url):
    session=requests.Session();session.trust_env=False
    session.proxies={'http':f'http://127.0.0.1:{port}','https':f'http://127.0.0.1:{port}'}
    try:
        response=session.get(url,timeout=15,allow_redirects=True)
        return {'status':response.status_code,'reachable':True,
                'access_verified':response.status_code<400}
    except requests.RequestException:return {'reachable':False,'access_verified':False,'error':'network_request_failed'}
    finally:session.close()

def verify_network(root,settings,limit=30,full=True):
    root=Path(root)
    all_records=load_json(root/'state'/'nodes.json',[])
    enabled={str(s['id']) for s in settings['sources'] if s.get('enabled',True)}
    records=[r for r in all_records if r['source_id'] in enabled]
    if not records:raise LocalError('initialize_first')
    discovery=root/'runtime'/'discovery'
    temporary=copy.deepcopy(settings)
    temporary['require_verified_exit']=False
    temporary.setdefault('provider_updates',{})['mode']='file'
    temporary['templates']={k:str(settings.get('templates',{}).get(k,root/'templates'/v)) for k,v in [('policy','policy.json'),('rules','rules.json')]}
    testing_records=copy.deepcopy(records)
    for record in testing_records:
        # Chain connectivity failures depend on the front node and are retested
        # with the current front. A verified country mismatch remains excluded.
        record['verification'].pop('chain_compatible',None)
        record['verification'].pop('chain',None)
        record['chain']=(not record.get('inherited_dialer') and not record.get('proxy',{}).get('dialer-proxy')
                         and record['region'] in {'JP','US','SG'}
                         and settings.get('overrides',{}).get(record['id'],{}).get('chain') is not False)
    candidate=generate(discovery,temporary,testing_records)
    home,data=isolated_config(root,candidate,settings['client']['app_dir'])
    data['mode']='rule'
    providers=data['proxy-providers']
    for provider in providers.values():provider['health-check']={'enable':False}
    single_providers=[n for n in providers if n.endswith('-single')]
    chain_providers=[n for n in providers if '-chain' in n]
    data['proxy-groups'].insert(0,{'name':'验收路径','type':'select','use':single_providers+chain_providers,'proxies':['REJECT']})
    data['rules'].insert(0,'DOMAIN,www.cloudflare.com,验收路径')
    (home/'config.yaml').write_text(yaml.safe_dump(data,allow_unicode=True,sort_keys=False),encoding='utf-8')
    report={'time':time.strftime('%Y-%m-%d %H:%M:%S'),'core':'existing FlClashCore',
            'scope':'isolated real network using installed core','single':{},'chain':{},'sites':{},'errors':[]}
    private=[]
    with Core(settings['client']['core_exe'],home,root) as core:
        core.call('config.setup',{'selected-map':{},'options':{}})
        core.call('listener.start')
        version=safe_api(data,'GET','/version')
        report['version']=version.get('version')
        proxy_map=safe_api(data,'GET','/proxies')['proxies']
        provider_state=safe_api(data,'GET','/providers/proxies').get('providers',{})
        provider_by_node={p['name']:key for key,v in provider_state.items() for p in v.get('proxies',[]) if p.get('name')}
        valid_names=set(proxy_map)|set(provider_by_node)
        report['loaded']={'proxy_objects':len(proxy_map),'matching_single_records':sum(r['name'] in valid_names for r in records),
                          'provider_count':len(providers)}
        report['loaded']['provider_node_counts']=[len(v.get('proxies',[])) for v in provider_state.values()]
        event_text=json.dumps(core.events,ensure_ascii=False).lower()
        report['loaded']['log_categories']={word:event_text.count(word) for word in ['not allowed','not subpath','no such','cannot find','failed','permission','path'] if word in event_text}
        def delay(record):
            try:
                name=record['name']
                prefix='/providers/proxies/'+quote(provider_by_node[name],safe='')+'/healthcheck/' if name in provider_by_node else '/proxies/'
                suffix='' if name in provider_by_node else '/delay'
                value=safe_api(data,'GET',prefix+quote(name,safe='')+suffix+'?url='+quote(settings['tests']['url'],safe='')+'&timeout=5000',timeout=8)
                return record,int(value.get('delay',-1)),'ok'
            except requests.HTTPError as error:return record,-1,'http_'+str(error.response.status_code)
            except requests.Timeout:return record,-1,'timeout'
            except Exception as error:return record,-1,type(error).__name__
        # Balanced source/region sampling; never test every residential endpoint by default.
        single=[r for r in records if r['single'] and r['name'] in valid_names]
        sample=[]
        for sid in sorted(enabled):
            sample.extend([r for r in single if r['source_id']==sid][:2])
        for region in ['JP','US','SG']:
            sample.extend([r for r in single if r['region']==region][:6])
        seen=set();sample=[r for r in sample if not(r['id'] in seen or seen.add(r['id']))][:max(6,limit)]
        values=core.batch([('proxy.testDelay',{'proxy-name':r['name'],'test-url':settings['tests']['url'],'timeout':5000}) for r in sample])
        measured=[(r,int(v.get('value',-1)),'ok' if v and v.get('value',-1)>=0 else 'delay_failed') for r,v in zip(sample,values) if isinstance(v,dict)]
        alive=sorted([(r,d) for r,d,e in measured if d>=0],key=lambda item:item[1])
        report['delay']={'sampled':len(sample),'reachable':len(alive),'sources_reachable':len({r['source_id'] for r,d in alive}),
                         'min_ms':min((d for r,d in alive),default=None),'measurement':'single hop'}
        report['delay']['error_categories']={e:sum(x[2]==e for x in measured) for e in {x[2] for x in measured}}
        if not alive:
            report['errors'].append('no_reachable_front_candidate')
            save_json(root/'state'/'network-report.json',report)
            return report
        front=next((r for r,d in alive if r['front'] and r['protocol']=='AnyTLS'),None)
        if not front:front=next((r for r,d in alive if r['front']),None)
        if not front:raise LocalError('no_reachable_front_candidate')
        core.call('proxy.select',{'group-name':'前置节点选择','proxy-name':front['name']})
        report['front']={'selected':True,'region_claim':front['region'],'source_id':front['source_id']}
        for region,label in [('JP','日本'),('US','美国'),('SG','新加坡')]:
            success=None
            candidates=[r for r,d in alive if r['region']==region]
            # Prefer another airport for a meaningful two-layer check.
            candidates.sort(key=lambda r:r['source_id']==front['source_id'])
            for record in candidates[:5]:
                core.call('proxy.select',{'group-name':'验收路径','proxy-name':record['name']})
                try:observed=trace_http(17890)
                except Exception:continue
                record['verification']['exit_region']=observed['loc']
                record['verification']['exit_checked_at']=report['time']
                record['verification']['exit_ip_hash']=hashlib.sha256(observed['ip'].encode()).hexdigest()
                record['exit_region']={'value':observed['loc'],'verified':True}
                private.append({'mode':'single','id':record['id'],'trace':observed})
                if observed['loc']==region:
                    success=record
                    report['single'][region]={'passed':True,'observed_region':observed['loc'],'source_id':record['source_id']}
                    break
            if success is None:
                report['single'][region]={'passed':False,'reason':'no_confirmed_exit_in_sample'}
            chain_candidates=[r for r in records if r['region']==region
                              and not r.get('inherited_dialer') and not r.get('proxy',{}).get('dialer-proxy')
                              and settings.get('overrides',{}).get(r['id'],{}).get('chain') is not False
                              and r['endpoint_hash']!=front['endpoint_hash']
                              and r['name']+' | 链'+region in valid_names]
            if success:
                chain_candidates.sort(key=lambda r:r['id']!=success['id'])
            chain_success=None
            for record in chain_candidates[:6]:
                chain_name=record['name']+' | 链'+region
                core.call('proxy.select',{'group-name':'验收路径','proxy-name':chain_name})
                try:
                    from candidate_detection import trace_with_front_connection,probe_node_names,_signature
                    observed,request_ms,front_seen=trace_with_front_connection(data,core.process.pid,front)
                    elapsed=core.call('proxy.testDelay',{'proxy-name':chain_name,'test-url':settings['tests']['url'],'timeout':8000},timeout=12).get('value')
                    # Probe uses the core's actual outbound dialers and records both node hits.
                    probe=core.call('probe.outboundIp',{'proxy-name':chain_name,'urls':[TRACE],'timeout':12000},timeout=18)
                    probe_names=probe_node_names(probe)
                    two_hits=front['name'] in probe_names and chain_name in probe_names
                    confirmed=two_hits or (front_seen and chain_name in probe_names)
                    passed=observed['loc']==region and confirmed and isinstance(elapsed,(int,float)) and elapsed>=0
                    record['verification']['chain_exit_region']=observed['loc']
                    record['verification']['chain_compatible']=passed
                    record['verification']['chain_front_id']=front['id']
                    record['verification']['chain_front_signature']=_signature(front)
                    record['verification']['chain_checked_at']=report['time']
                    record['verification']['chain_ms']=elapsed
                    record['verification']['chain_request_ms']=request_ms
                    record['verification']['chain_route_evidence']='probe_two_nodes' if two_hits else ('isolated_front_tcp_and_landing_probe' if confirmed else 'unconfirmed')
                    private.append({'mode':'chain','id':record['id'],'front_id':front['id'],'trace':observed,'probe':probe})
                    if not passed:continue
                    chain_success=record
                    report['chain'][region]={'passed':True,'observed_region':observed['loc'],'complete_chain_ms':elapsed,
                        'source_id':record['source_id'],'cross_source':record['source_id']!=front['source_id'],
                        'two_node_hits':two_hits,'front_tcp_connection_observed':front_seen,'two_layers_confirmed':confirmed,
                        'complete_request_ms':request_ms,'chain_labels_count':len(probe.get('chains',[])) if isinstance(probe,dict) else 0,
                        'hit_count':len(probe.get('hits',[])) if isinstance(probe,dict) else 0,
                        'hit_fields':list(probe.get('hits',[{}])[0]) if isinstance(probe,dict) and probe.get('hits') else [],
                        'probe_shape':list(probe) if isinstance(probe,dict) else type(probe).__name__}
                    break
                except Exception:
                    record['verification']['chain_compatible']=False
                    continue
            if chain_success is None:
                report['chain'][region]={'passed':False,'reason':'no_confirmed_chain_in_sample'}
            elif region=='JP' and full:
                core.call('proxy.select',{'group-name':'AI 服务','proxy-name':chain_success['name']+' | 链JP'})
                report['sites']['AI_service']=request_site(17890,'https://chatgpt.com/')
                report['sites']['OpenAI_API']=request_site(17890,'https://api.openai.com/')
        if full:
            report['sites']['ordinary_web']=request_site(17890,'https://www.wikipedia.org/')
            report['sites']['domestic_direct']=request_site(17890,'https://www.baidu.com/')
            # Independent per-business node choices must not change shared front or another business.
            others=[r for r,d in alive if r['id']!=front['id']]
            if others:
                core.call('proxy.select',{'group-name':'Google 服务','proxy-name':front['name']})
                core.call('proxy.select',{'group-name':'流媒体','proxy-name':others[0]['name']})
                after=safe_api(data,'GET','/proxies')['proxies']
                report['business_independence']=after['Google 服务'].get('now')==front['name'] and after['流媒体'].get('now')==others[0]['name']
            try:
                group=safe_api(data,'GET','/group/'+quote('全机场自动选择',safe='')+'/delay?url='+quote(settings['tests']['url'],safe='')+'&timeout=5000',timeout=35)
                report['automatic_group_test']={'executed':True,'successful':sum(v>=0 for v in group.values() if isinstance(v,(int,float)))}
            except Exception:report['automatic_group_test']={'executed':False,'error':'group_test_failed'}
    save_json(root/'state'/'nodes.json',all_records)
    save_json(root/'state'/'private-network.json',private)
    report['integrity']=original_integrity(root,settings)
    report['not_verified']=['DNS leakage beyond existing DNS policy','UDP full chain data transfer','logged-in ChatGPT/Codex operation','all individual nodes']
    save_json(root/'state'/'network-report.json',report)
    return report
