"""Private on-device source discovery, subscription adaptation and LKG update."""
from __future__ import annotations

import base64
import copy
import json
import os
import pathlib
import re
import sqlite3
import tempfile
from datetime import datetime,timezone
from urllib.parse import parse_qs,unquote,urlsplit

import requests
import yaml
from node_engine import DEFAULT_EXCLUSIONS,DEFAULT_REGIONS,normalize_source


def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def atomic_write(path: pathlib.Path, text: str):
    path.parent.mkdir(parents=True,exist_ok=True)
    fd,temp = tempfile.mkstemp(prefix=path.name+'.',suffix='.tmp',dir=path.parent)
    try:
        with os.fdopen(fd,'w',encoding='utf-8',newline='\n') as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp,path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def save_json(path: pathlib.Path, data):
    atomic_write(path,json.dumps(data,ensure_ascii=False,indent=2)+'\n')


def load_json(path: pathlib.Path, default):
    return json.loads(path.read_text(encoding='utf-8')) if path.exists() else copy.deepcopy(default)


def decode64(text: str) -> str:
    compact = re.sub(r'\s+','',text)
    return base64.urlsafe_b64decode(compact+'='*((-len(compact))%4)).decode('utf-8-sig')


def uri_proxy(line: str) -> dict:
    scheme=line.split('://',1)[0].lower()
    if scheme=='vmess':
        d=json.loads(decode64(line.split('://',1)[1]))
        p={'name':d.get('ps','VMess'),'type':'vmess','server':d['add'],'port':int(d['port']),
           'uuid':d['id'],'alterId':int(d.get('aid',0)),'cipher':d.get('scy','auto')}
        network=d.get('net','tcp')
        if network!='tcp': p['network']=network
        if d.get('tls')=='tls': p['tls']=True
        if d.get('sni'): p['servername']=d['sni']
        if d.get('fp'): p['client-fingerprint']=d['fp']
        if d.get('alpn'): p['alpn']=str(d['alpn']).split(',')
        if network=='ws': p['ws-opts']={'path':d.get('path','/'),'headers':{'Host':d.get('host','')}}
        if network=='grpc': p['grpc-opts']={'grpc-service-name':d.get('path','')}
        if network=='tcp' and d.get('type')=='http':
            p['network']='http';p['http-opts']={'path':[d.get('path','/')],'headers':{'Host':[d.get('host','')]}}
        return p
    if scheme=='ss':
        body=line.split('://',1)[1]
        main,_,fragment=body.partition('#')
        main,_,query_text=main.partition('?')
        if '@' not in main:
            main=decode64(main)
        user,endpoint=main.rsplit('@',1)
        if ':' not in user: user=decode64(user)
        cipher,password=unquote(user).split(':',1)
        endpoint_url=urlsplit('ss://'+endpoint)
        p={'name':unquote(fragment) or 'Shadowsocks','type':'ss','server':endpoint_url.hostname,
           'port':endpoint_url.port,'cipher':cipher,'password':password,'udp':True}
        query=parse_qs(query_text)
        if query.get('plugin'):
            plugin=query['plugin'][0].split(';')
            p['plugin']=plugin[0]
            opts={}
            for item in plugin[1:]:
                key,sep,value=item.partition('=');opts[key]=value if sep else True
            p['plugin-opts']=opts
        return p
    if scheme=='ssr':
        text=decode64(line.split('://',1)[1])
        main,_,qs=text.partition('/?')
        server,port,protocol,cipher,obfs,password=main.rsplit(':',5)
        q=parse_qs(qs)
        p={'name':decode64(q['remarks'][0]) if q.get('remarks') else 'ShadowsocksR',
           'type':'ssr','server':server,'port':int(port),'protocol':protocol,'cipher':cipher,
           'obfs':obfs,'password':decode64(password)}
        for field,key in [('protocol-param','protoparam'),('obfs-param','obfsparam')]:
            if q.get(key):p[field]=decode64(q[key][0])
        return p
    allowed={'vless','trojan','hysteria2','hy2','hysteria','socks5','socks','http','https','tuic'}
    if scheme not in allowed:
        raise ValueError('unsupported_uri_scheme')
    u=urlsplit(line);q={k:v[-1] for k,v in parse_qs(u.query).items()}
    typ={'hy2':'hysteria2','socks':'socks5','https':'http'}.get(scheme,scheme)
    p={'name':unquote(u.fragment) or typ.upper(),'type':typ,'server':u.hostname,'port':u.port}
    if typ=='vless':p['uuid']=unquote(u.username or '')
    elif typ in {'trojan','hysteria2'}:p['password']=unquote(u.username or '')
    elif typ=='hysteria':p['auth-str']=unquote(u.username or '')
    elif typ=='tuic':p.update(uuid=unquote(u.username or ''),password=unquote(u.password or ''))
    else:
        if u.username:p['username']=unquote(u.username)
        if u.password:p['password']=unquote(u.password)
    if scheme=='https':p['tls']=True
    if q.get('security') in {'tls','reality'} or typ=='trojan':p['tls']=True
    if q.get('sni') or q.get('peer'):p['sni']=q.get('sni',q.get('peer'))
    if q.get('fp'):p['client-fingerprint']=q['fp']
    if q.get('alpn'):p['alpn']=q['alpn'].split(',')
    if q.get('flow'):p['flow']=q['flow']
    if q.get('allowInsecure')=='1' or q.get('insecure')=='1':p['skip-cert-verify']=True
    if q.get('security')=='reality':
        p['reality-opts']={'public-key':q.get('pbk',''),'short-id':q.get('sid','')}
    network=q.get('type',q.get('network','tcp'))
    if network not in {'tcp','none'}:p['network']=network
    if network=='ws':p['ws-opts']={'path':q.get('path','/'),'headers':{'Host':q.get('host','')}}
    if network=='grpc':p['grpc-opts']={'grpc-service-name':q.get('serviceName','')}
    if network=='xhttp':p['xhttp-opts']={'path':q.get('path','/'),'host':q.get('host',''),'mode':q.get('mode','auto')}
    if typ=='hysteria2' and q.get('obfs'):
        p['obfs']=q['obfs'];p['obfs-password']=q.get('obfs-password','')
    p['udp']=q.get('udp','true').lower()!='false'
    return p


def parse_payload(text: str) -> dict:
    text=text.lstrip('\ufeff').strip()
    if not text or len(text)>25_000_000:raise ValueError('empty_or_oversized_subscription')
    try:
        parsed=yaml.safe_load(text)
    except yaml.YAMLError:
        parsed=None
    if isinstance(parsed,dict) and 'proxies' in parsed:
        if not isinstance(parsed['proxies'],list):raise ValueError('invalid_proxy_list')
        return parsed
    if isinstance(parsed,list) and all(isinstance(x,dict) for x in parsed):
        return {'proxies':parsed}
    if '://' not in text:
        try:text=decode64(text)
        except Exception as error:raise ValueError('unsupported_subscription_format') from error
    nodes=[]
    for line in text.splitlines():
        line=line.strip()
        if not line or line.startswith('#'):continue
        if '://' not in line:raise ValueError('invalid_uri_subscription_line')
        nodes.append(uri_proxy(line))
    if not nodes:raise ValueError('no_subscription_nodes')
    return {'proxies':nodes}


def native_format(text: str) -> str:
    """Classify a response locally without returning any private content."""
    text=text.lstrip('\ufeff').strip()
    try:parsed=yaml.safe_load(text)
    except yaml.YAMLError:parsed=None
    if isinstance(parsed,dict) and isinstance(parsed.get('proxies'),list):return 'yaml-proxies'
    if isinstance(parsed,list):return 'yaml-list'
    if '://' in text:return 'uri'
    try:
        decoded=decode64(text)
        if '://' in decoded:return 'base64-uri'
    except Exception:pass
    return 'unknown'


def initialize_settings(root,app_dir) -> dict:
    root,app_dir=pathlib.Path(root),pathlib.Path(app_dir)
    root.mkdir(parents=True,exist_ok=True)
    existing=load_json(root/'settings.json',{})
    if existing:return existing
    conn=sqlite3.connect('file:'+(app_dir/'database.sqlite').as_posix()+'?mode=ro',uri=True)
    conn.row_factory=sqlite3.Row
    rows=conn.execute('SELECT id,type,label,url FROM profiles ORDER BY "order"').fetchall()
    conn.close()
    sources=[]
    for row in rows:
        label=row['label']
        if label=='多机场统一代理':continue
        if '@' in label:label='GLaDOS' if 'glados' in label.lower() else '机场-'+str(row['id'])[-6:]
        source={'id':str(row['id']),'name':label,'enabled':True,'kind':'url' if row['type']=='url' else 'file',
                'interval':3600,'profile_path':str(app_dir/'profiles'/f"{row['id']}.yaml")}
        source['url' if source['kind']=='url' else 'path']=row['url'] if source['kind']=='url' else source['profile_path']
        sources.append(source)
    base=root/'base.yaml'
    atomic_write(base,(app_dir/'config.yaml').read_text(encoding='utf-8'))
    reference=next((s['profile_path'] for s in sources if '宝可梦' in s['name']),None)
    if reference:
        reference_path=root/'reference-rules.yaml'
        original=yaml.safe_load(pathlib.Path(reference).read_text(encoding='utf-8')) or {}
        atomic_write(reference_path,yaml.safe_dump({'rules':original.get('rules',[]),
                    'proxy-groups':[{k:g[k] for k in ('name','type') if k in g} for g in original.get('proxy-groups',[])]},
                    allow_unicode=True,sort_keys=False))
    settings={'version':1,'sources':sources,'classification':{'regions':DEFAULT_REGIONS,'exclude_patterns':DEFAULT_EXCLUSIONS},
              'overrides':{},'front':{'include_sources':[],'exclude_ids':[]},
              'tests':{'url':'https://www.gstatic.com/generate_204','interval':300,'tolerance':50,'timeout':5000},
              'business_defaults':{'AI 服务':'日本链式代理','Google 服务':'统一代理','流媒体':'统一代理',
                'Telegram':'统一代理','社交媒体':'统一代理','游戏平台':'统一代理','Apple 服务':'DIRECT',
                'Microsoft 服务':'统一代理','广告拦截':'REJECT','国内流量':'DIRECT','其他流量':'统一代理'},
              'user_rules':[],'require_verified_exit':True,'client':{'app_dir':str(app_dir),'core_exe':r'C:\Program Files\office91\FlClashCore.exe',
              'profile_name':'多机场统一代理'},'base':str(base),'reference_rules':str(root/'reference-rules.yaml'),
              'download':{'timeout':25,'proxy':None,'user_agent':'Clash.Meta'},'created_at':now()}
    save_json(root/'settings.json',settings)
    return settings


def source_text(source: dict,root: pathlib.Path,settings: dict,fetch: bool) -> str:
    if source.get('kind')=='url' and fetch:
        url=str(source.get('url',''))
        if urlsplit(url).scheme not in {'http','https'}:raise ValueError('invalid_subscription_url')
        session=requests.Session();session.trust_env=False
        download=settings.get('download',{})
        proxy=download.get('proxy')
        if proxy:session.proxies={'http':proxy,'https':proxy}
        headers={'User-Agent':download.get('user_agent','Clash.Meta')}
        headers.update(source.get('headers',{}))
        try:
            response=session.get(url,headers=headers,timeout=download.get('timeout',25))
            response.raise_for_status()
            return response.content.decode('utf-8-sig')
        finally:session.close()
    cache=root/'cache'/f"{source['id']}.yaml"
    location=source.get('path') if source.get('kind')=='file' else None
    if location:return pathlib.Path(location).read_text(encoding='utf-8-sig')
    if cache.exists():return cache.read_text(encoding='utf-8')
    if source.get('profile_path'):return pathlib.Path(source['profile_path']).read_text(encoding='utf-8-sig')
    raise ValueError('no_local_subscription_cache')


def failure_category(error: Exception) -> str:
    if isinstance(error,requests.HTTPError):
        return 'http_'+str(error.response.status_code if error.response is not None else 'error')
    if isinstance(error,requests.Timeout):return 'request_timeout'
    if isinstance(error,requests.exceptions.SSLError):return 'tls_error'
    if isinstance(error,requests.RequestException):return 'request_failed'
    if isinstance(error,(OSError,UnicodeError)):return 'local_read_or_encoding_error'
    if isinstance(error,ValueError):
        safe={'invalid_subscription_url','empty_or_oversized_subscription','unsupported_subscription_format',
              'invalid_proxy_list','invalid_uri_subscription_line','no_subscription_nodes',
              'unsupported_uri_scheme','no_local_subscription_cache','no_valid_nodes','core_source_rejected'}
        return str(error) if str(error) in safe else 'subscription_parse_error'
    return 'subscription_processing_error'


def update_sources(root,settings,source_id=None,fetch=True,validator=None) -> dict:
    from native_topology import compile_native_topology
    root=pathlib.Path(root)
    state=root/'state';state.mkdir(parents=True,exist_ok=True)
    previous=load_json(state/'nodes.json',[])
    statuses=load_json(state/'source_status.json',{})
    excluded_all=load_json(state/'excluded.json',[])
    native_topologies=load_json(state/'native-topology.json',{})
    records={str(s['id']):[r for r in previous if r.get('source_id')==str(s['id'])]
             for s in settings.get('sources',[])}
    results=[]
    for source in settings.get('sources',[]):
        sid=str(source['id'])
        if source_id is not None and sid!=str(source_id):continue
        if not source.get('enabled',True):
            statuses[sid]={**statuses.get(sid,{}),'status':'disabled','count':len(records.get(sid,[])),'checked_at':now()}
            results.append({'source_id':sid,'status':'disabled','count':len(records.get(sid,[]))})
            continue
        prior=records.get(sid,[])
        excluded=[]
        try:
            text=source_text(source,root,settings,fetch)
            response_format=native_format(text)
            payload=parse_payload(text)
            normalized,excluded=normalize_source(source,payload,prior,settings)
            topology=compile_native_topology(source,payload,normalized,native_topologies.get(sid))
            excluded.extend({'source_id':sid,'node_id':r['id'],'original_name':r['original_name'],
                             'reason':r['native_chain_error']} for r in normalized if r.get('native_chain_error'))
            if not normalized:raise ValueError('no_valid_nodes')
            if not any(r['single'] for r in normalized) and not topology['supported']:
                raise ValueError('no_valid_nodes')
            if validator is not None and validator(source,payload,normalized) is False:
                raise ValueError('core_source_rejected')
            atomic_write(root/'cache'/f'{sid}.yaml',yaml.safe_dump(payload,allow_unicode=True,sort_keys=False))
            records[sid]=normalized
            native_topologies[sid]=topology
            excluded_all=[r for r in excluded_all if r.get('source_id')!=sid]+excluded
            old_ids={r['id'] for r in prior};new_ids={r['id'] for r in normalized}
            stats={'added':len(new_ids-old_ids),'deleted':len(old_ids-new_ids),
                   'renamed':sum(bool(r.get('renamed')) for r in normalized),
                   'changed':sum(bool(r.get('connection_changed')) for r in normalized)}
            prior_format=statuses.get(sid,{}).get('native_format')
            statuses[sid]={'status':'ok','count':len(normalized),'excluded':len(excluded),
                'checked_at':now(),'last_valid_at':now(),'origin':'remote' if fetch and source['kind']=='url' else 'local',
                'changes':stats}
            if fetch and source.get('kind')=='url':statuses[sid]['native_format']=response_format
            elif prior_format:statuses[sid]['native_format']=prior_format
            statuses[sid]['native_chain']={'supported':topology['supported'],'rejected':topology['rejected'],
                                           'errors':topology['errors']}
        except Exception as error:
            category=failure_category(error)
            older=statuses.get(sid,{})
            statuses[sid]={'status':'stale' if prior else 'unavailable','count':len(prior),'checked_at':now(),
                          'last_valid_at':older.get('last_valid_at'),'error':category,'using_last_valid':bool(prior)}
            if older.get('native_format'):statuses[sid]['native_format']=older['native_format']
            if category=='no_valid_nodes':
                excluded_all=[r for r in excluded_all if r.get('source_id')!=sid]+excluded
        results.append({'source_id':sid,**statuses[sid]})
    enabled={str(s['id']) for s in settings.get('sources',[]) if s.get('enabled',True)}
    all_records=[r for sid,items in records.items() if sid in enabled for r in items]
    seen={}
    for record in all_records:
        record.pop('duplicate_of',None);record.pop('duplicate_sources',None)
        key=record['connection_hash']
        if record.get('native_chain'):
            # Identical landing parameters can lead through different source
            # front graphs; those complete routes are not duplicates.
            key+=':'+record.get('native_topology_hash','')
        if key in seen:
            record['duplicate_of']=seen[key]['id']
            seen[key].setdefault('duplicate_sources',[]).append(record['source_id'])
        else:seen[key]=record
    # Disabled source state is kept privately so re-enabling can retain identity and LKG.
    preserved=[r for sid,items in records.items() if sid not in enabled for r in items]
    save_json(state/'nodes.json',all_records+preserved)
    save_json(state/'source_status.json',statuses)
    save_json(state/'excluded.json',excluded_all)
    save_json(state/'native-topology.json',native_topologies)
    safe_mapping=[{k:r.get(k) for k in ('id','source_id','source_name','original_name','name','region','protocol',
                  'single','front','chain','attributes','verification','region_evidence','entry_region','exit_region',
                  'aliases','previous_normalized_names','naming_version','duplicate_of','duplicate_sources','connection_changed')} for r in all_records]
    for mapping,record in zip(safe_mapping,all_records):
        mapping.update({key:record[key] for key in ('native_chain','native_chain_error','native_topology_hash',
                       'native_topology_changed') if key in record})
    save_json(state/'node-map.json',safe_mapping)
    return {'sources':results,'nodes':len(all_records),'unique_connections':len(seen),
            'single':sum(r['single'] for r in all_records),'front':sum(r['front'] for r in all_records),
            'chain':sum(r['chain'] for r in all_records),'regions':{code:sum(r['region']==code for r in all_records)
                  for code in list(DEFAULT_REGIONS)+['UNKNOWN']}}
