"""Local FlClash adapter. Raw configuration never leaves this process."""
import copy
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import struct
import subprocess
import time
import urllib.request
import yaml


class LocalError(Exception):
    pass


class Core:
    """Short-lived, existing FlClashCore; no system proxy/TUN changes."""
    def __init__(self, exe, home, safe_root=None):
        import win32file
        import win32pipe
        self.file = win32file
        self.pipe_api = win32pipe
        self.home = Path(home)
        self.home.mkdir(parents=True, exist_ok=True)
        pipe = r'\\.\pipe\unified-test-' + secrets.token_hex(12)
        self.pipe = win32pipe.CreateNamedPipe(pipe, win32pipe.PIPE_ACCESS_DUPLEX,
                     win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT,
                     1, 2**20, 2**20, 0, None)
        environment = os.environ.copy()
        if safe_root:
            environment['SAFE_PATHS'] = str(safe_root)
        self.process = subprocess.Popen([str(exe), pipe], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, env=environment,
                         creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        win32pipe.ConnectNamedPipe(self.pipe,None)
        self.number = 0
        self.events = []
        self.call('core.init', {'home-dir':str(self.home),'version':0})

    def read(self, count, deadline):
        data = bytearray()
        while len(data) < count:
            if self.process.poll() is not None:
                raise LocalError('core_process_exited')
            try:
                available = self.pipe_api.PeekNamedPipe(self.pipe,0)[1]
            except Exception:
                raise LocalError('core_pipe_closed') from None
            if not available:
                if time.monotonic() > deadline:
                    raise LocalError('core_response_timeout')
                time.sleep(.02)
                continue
            data.extend(self.file.ReadFile(self.pipe,min(available,count-len(data)))[1])
        return bytes(data)

    def call(self, method, arguments=None, timeout=40):
        self.number += 1
        number = str(self.number)
        request = json.dumps({'id':number,'method':method,'arguments':arguments},ensure_ascii=False).encode()
        self.file.WriteFile(self.pipe,struct.pack('<I',len(request))+request)
        deadline = time.monotonic()+timeout
        while True:
            size = struct.unpack('<I',self.read(4,deadline))[0]
            if size > 64*2**20:
                raise LocalError('core_response_too_large')
            reply = json.loads(self.read(size,deadline))
            if str(reply.get('id')) != number:
                if len(self.events)<200:
                    self.events.append(reply)
                continue
            if reply.get('error'):
                error=reply['error']
                code=error.get('code','core_error') if isinstance(error,dict) else 'core_error'
                raise LocalError(str(code) if str(code).replace('_','').isalnum() else 'core_error')
            result=reply.get('result')
            if reply.get('file'):
                result=json.loads(Path(reply['file']).read_text(encoding='utf-8'))
            if isinstance(result,dict) and result.get('error'):
                raise LocalError('core_config_rejected')
            return result

    def batch(self, requests, timeout=50):
        pending={}
        for index,(method,arguments) in enumerate(requests):
            self.number+=1
            number=str(self.number)
            body=json.dumps({'id':number,'method':method,'arguments':arguments},ensure_ascii=False).encode()
            self.file.WriteFile(self.pipe,struct.pack('<I',len(body))+body)
            pending[number]=index
        deadline=time.monotonic()+timeout
        results=[None]*len(requests)
        while pending:
            size=struct.unpack('<I',self.read(4,deadline))[0]
            reply=json.loads(self.read(size,deadline))
            number=str(reply.get('id'))
            if number not in pending:
                if len(self.events)<200:self.events.append(reply)
                continue
            index=pending.pop(number)
            results[index]=None if reply.get('error') else reply.get('result')
        return results

    def close(self):
        try:
            self.call('listener.stop',timeout=3)
        except Exception:
            pass
        try:
            self.file.CloseHandle(self.pipe)
        except Exception:
            pass
        if self.process.poll() is None:
            self.process.terminate()
            try:self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:self.process.kill()

    def __enter__(self):return self
    def __exit__(self,*args):self.close()


def isolated_config(root, config, app_dir, port=17890, controller=19090):
    home=Path(root)/'runtime'/'core-test'
    home.mkdir(parents=True,exist_ok=True)
    data=yaml.safe_load(Path(config).read_text(encoding='utf-8'))
    for key in ['port','socks-port','redir-port','tproxy-port']:
        data[key]=0
    data['mixed-port']=port
    data['tun']={'enable':False}
    data['external-controller']=f'127.0.0.1:{controller}'
    data['external-controller-pipe']=''
    data['secret']=secrets.token_hex(24)
    data['allow-lan']=False
    # Keep all provider paths inside the isolated core home. The actual client
    # independently confines paths to its own providers directory.
    for section in ['proxy-providers','rule-providers']:
        for name,provider in (data.get(section) or {}).items():
            if provider.get('type')=='inline':continue
            original=Path(provider.get('path',''))
            if original.is_file():
                target=home/'providers'/section/(hashlib.sha256(name.encode()).hexdigest()+'.yaml')
                target.parent.mkdir(parents=True,exist_ok=True)
                shutil.copy2(original,target)
                provider['path']=target.as_posix()
    if isinstance(data.get('dns'),dict):
        data['dns']['listen']=''
    for name in ['GEOIP.dat','GEOSITE.dat','GEOIP.metadb','ASN.mmdb']:
        original=Path(app_dir)/name
        if original.exists() and not (home/name).exists():
            shutil.copy2(original,home/name)
    (home/'config.yaml').write_text(yaml.safe_dump(data,allow_unicode=True,sort_keys=False),encoding='utf-8')
    return home,data


def _provider_node_names(provider,config_path=None):
    if provider.get('type')=='inline':
        nodes=provider.get('payload',[])
    else:
        raw=provider.get('path')
        if not raw:return set()
        source=Path(raw)
        if config_path is not None and not source.is_absolute():
            source=Path(config_path).parent/source
        payload=yaml.safe_load(source.read_text(encoding='utf-8-sig')) or {}
        nodes=payload.get('proxies',[]) if isinstance(payload,dict) else []
    if not isinstance(nodes,list):return set()
    override=provider.get('override') or {}
    prefix=str(override.get('additional-prefix',''))
    suffix=str(override.get('additional-suffix',''))
    return {prefix+proxy['name']+suffix for proxy in nodes
            if isinstance(proxy,dict) and isinstance(proxy.get('name'),str)}


def region_loading_report(data,proxies,strict=True):
    loaded={}
    def visit(value,key=None):
        if isinstance(value,dict):
            if isinstance(value.get('name'),str):loaded[value['name']]=value
            elif key and ('all' in value or 'now' in value):loaded[key]=value
            for child_key,child in value.items():visit(child,child_key)
        elif isinstance(value,list):
            for child in value:visit(child)
    visit(proxies)
    groups={g['name']:g for g in data.get('proxy-groups',[])}
    builtins={'DIRECT','REJECT','REJECT-DROP','PASS','COMPATIBLE'}
    explicit_names={proxy['name'] for proxy in data.get('proxies',[])
                    if isinstance(proxy,dict) and isinstance(proxy.get('name'),str)
                    and proxy['name'] not in groups and proxy['name'] not in builtins}
    provider_names={}
    result={}
    aliases=(data.get('x-flclash-unified') or {}).get('group-aliases') or {}
    checked=set()
    for label in ('日本','美国','新加坡'):
        for entry,auto in [(label,label+'自动'),(label+'落地',label+'落地自动'),
                           (label+'链式代理',label+'链式自动'),(label+'单跳代理',label+'单跳自动')]:
            entry=_group_alias(entry,aliases,groups)
            auto=_group_alias(auto,aliases,groups)
            if entry not in groups or entry in checked:continue
            checked.add(entry)
            definition=groups[entry]
            # Explicit references are independent of provider include/exclude filters.
            expected={name for name in definition.get('proxies',[]) if name in explicit_names}
            pattern=re.compile(definition.get('filter','.*'))
            exclude=re.compile(definition['exclude-filter']) if definition.get('exclude-filter') else None
            for name in definition.get('use',[]):
                provider=data.get('proxy-providers',{}).get(name,{})
                if provider.get('type') not in {'file','inline'}:continue
                if name not in provider_names:provider_names[name]=_provider_node_names(provider)
                expected.update(effective for effective in provider_names[name]
                                if pattern.search(effective) and not (exclude and exclude.search(effective)))
            parent=loaded.get(entry,{})
            automatic=loaded.get(auto,{})
            actual={n for n in parent.get('all',[]) if n not in groups and n not in builtins}
            auto_actual={n for n in automatic.get('all',[]) if n not in groups and n not in builtins}
            ok=actual==expected and auto_actual==expected
            if expected and (not isinstance(parent.get('all'),list) or not isinstance(automatic.get('all'),list)):
                ok=False
            result[entry]={'expected_nodes':len(expected),'manual_nodes':len(actual),
                           'automatic_nodes':len(auto_actual),'same_candidates':ok}
            if not ok and strict:raise LocalError('core_region_candidates_missing')
    return result


def validate(root, settings, path):
    home,data=isolated_config(root,path,settings['client']['app_dir'])
    with Core(settings['client']['core_exe'],home,root) as core:
        syntax=core.call('config.validate',{'path':str(home/'config.yaml')})
        if syntax not in [None,'',True] and isinstance(syntax,str):
            raise LocalError('core_syntax_rejected')
        setup=core.call('config.setup',{'selected-map':{},'options':{}},timeout=55)
        # File providers may finish loading after setup has returned. Accept
        # only a complete parent/automatic pool, with a bounded startup wait.
        deadline=time.monotonic()+10
        while True:
            proxies=core.call('proxy.list',timeout=5)
            region_result=region_loading_report(data,proxies,strict=False)
            if all(row['same_candidates'] for row in region_result.values()):
                break
            if time.monotonic()>=deadline:
                raise LocalError('core_region_candidates_missing')
            time.sleep(.1)
        providers=core.call('provider.list')
        result={'syntax':True,'core_parse':True,'proxy_result_type':type(proxies).__name__,
                'provider_result_type':type(providers).__name__,
                'setup_result_type':type(setup).__name__}
        # The caller checks counts; never expose raw provider/proxy objects.
        if isinstance(proxies,dict):result['proxy_keys']=list(proxies)[:8]
        if isinstance(providers,dict):result['provider_count']=len(providers)
        result['region_loading']=region_result
        return result


def profiles(app_dir):
    db=Path(app_dir)/'database.sqlite'
    with closing(sqlite3.connect('file:'+db.as_posix()+'?mode=ro',uri=True)) as conn:
        conn.row_factory=sqlite3.Row
        return [dict(x) for x in conn.execute('SELECT * FROM profiles ORDER BY "order"')]


def _group_alias(value,aliases,groups):
    """Keep an existing name and resolve old aliases without following cycles."""
    visited=set()
    while value not in groups and value in aliases:
        if value in visited:return None
        visited.add(value)
        value=aliases[value]
        if not isinstance(value,str):return None
    return value


def project_group_structure(data,require_manual=True):
    if not isinstance(data,dict):return False
    groups={g['name'] for g in data.get('proxy-groups',[]) if isinstance(g,dict) and isinstance(g.get('name'),str)}
    aliases=(data.get('x-flclash-unified') or {}).get('group-aliases') or {}
    if not isinstance(aliases,dict):return False
    base={'统一代理','前置节点选择','AI 服务'}
    if require_manual:base.update({'全机场手动选择','固定出口模式'})
    if not base.issubset(groups):return False
    layouts=[{'日本','美国','新加坡','其他','日本落地','美国落地','新加坡落地'},
             {'日本链式代理','美国链式代理','新加坡链式代理'},
             {'日本落地节点选择','美国落地节点选择','新加坡落地节点选择'}]
    return any(all(_group_alias(name,aliases,groups) in groups for name in layout)
               for layout in layouts)


def _project_structure(path, expected_providers):
    try:
        data=yaml.safe_load(path.read_text(encoding='utf-8-sig'))
        if not isinstance(data,dict):return False
        providers=set(data.get('proxy-providers') or {})
        return (project_group_structure(data) and bool(providers) and bool(expected_providers)
                and providers.issubset(expected_providers) and not data.get('proxies')
                and isinstance(data.get('rules'),list))
    except Exception:
        return False


def deployed_profile(settings,root=None):
    items=profiles(settings['client']['app_dir'])
    app=Path(settings['client']['app_dir'])
    if root is not None:
        root=Path(root)
        state=root/'state'/'deployment.json'
        try:
            prior=json.loads(state.read_text(encoding='utf-8')) if state.exists() else {}
        except (OSError,ValueError):
            raise LocalError('flclash_deployment_state_invalid') from None
        bound=[x for x in items if str(x['id'])==str(prior.get('profile_id'))
               and (app/'profiles'/f"{x['id']}.yaml").is_file()]
        if len(bound)==1:return bound[0]
    label=settings['client'].get('profile_name','多机场统一代理')
    matching=[x for x in items if x['label']==label]
    if len(matching)>1:raise LocalError('flclash_project_profile_ambiguous')
    if len(matching)==1:return matching[0]
    if root is not None:
        expected=set()
        try:
            state=root/'state'/'generation.json'
            generation=json.loads(state.read_text(encoding='utf-8')) if state.exists() else {}
            path=Path(generation.get('configuration') or root/'多机场统一代理.yaml')
            if path.is_file():
                data=yaml.safe_load(path.read_text(encoding='utf-8-sig')) or {}
                expected=set(data.get('proxy-providers') or {})
        except Exception:
            raise LocalError('flclash_generation_state_invalid') from None
        matching=[x for x in items if _project_structure(app/'profiles'/f"{x['id']}.yaml",expected)]
        if len(matching)>1:raise LocalError('flclash_project_profile_ambiguous')
        if len(matching)==1:return matching[0]
    raise LocalError('import_profile_in_flclash_first')


def _provider_cache_plan(settings,config,profile_id):
    """Mirror the installed v0.9.5 path rewrite; metadata verified at runtime."""
    data=yaml.safe_load(Path(config).read_text(encoding='utf-8'))
    if not str(profile_id).isdigit():raise LocalError('flclash_profile_id_invalid')
    dest=Path(settings['client']['app_dir'])/'profiles'/'providers'/str(profile_id)
    plan=[]
    for section,kind in [('proxy-providers','proxies'),('rule-providers','rules')]:
        for name,value in (data.get(section) or {}).items():
            if value.get('type')=='inline':continue
            url=value.get('url','')
            identifier=name+'@'+url if url else section+'/'+name
            digest=hashlib.md5(identifier.encode()).hexdigest()
            target=dest/kind/digest
            original=Path(value.get('path',''))
            if not original.is_absolute():original=Path(config).parent/original
            if value.get('type')=='http' and target.is_file():
                plan.append((target,None))
                continue
            if not original.is_file():raise LocalError('flclash_provider_source_missing')
            plan.append((target,original))
    return plan


def _atomic_bytes(path,content):
    path.parent.mkdir(parents=True,exist_ok=True)
    pending=path.with_name(path.name+'.pending-'+secrets.token_hex(4))
    try:
        pending.write_bytes(content)
        os.replace(pending,path)
    finally:
        if pending.exists():pending.unlink()


def stage_provider_cache(settings, config, profile_id):
    plan=_provider_cache_plan(settings,config,profile_id)
    for target,original in plan:
        if original is not None:_atomic_bytes(target,original.read_bytes())
    return len(plan)


def migrate_selected_map(selected,data,config_path):
    """Prefer valid current keys; discard aliases that become self selections."""
    groups={g['name']:g for g in data.get('proxy-groups',[]) if isinstance(g,dict) and isinstance(g.get('name'),str)}
    aliases=(data.get('x-flclash-unified') or {}).get('group-aliases') or {}
    if (not isinstance(selected,dict) or not isinstance(aliases,dict)
            or any(not isinstance(k,str) or not isinstance(v,str) for k,v in selected.items())
            or any(not isinstance(k,str) or not isinstance(v,str) for k,v in aliases.items())):
        raise ValueError('selected_map_invalid')
    providers=data.get('proxy-providers') or {}
    provider_names={}

    def valid_candidate(name,value):
        group=groups[name]
        if value in group.get('proxies',[]):return True
        if value in groups or value in {'DIRECT','REJECT','REJECT-DROP','PASS','COMPATIBLE'}:return False
        try:
            include=re.compile(group.get('filter') or '.*')
            exclude=re.compile(group['exclude-filter']) if group.get('exclude-filter') else None
        except (TypeError,re.error):return False
        if not include.search(value) or (exclude and exclude.search(value)):return False
        for key in group.get('use',[]):
            provider=providers.get(key) or {}
            if key not in provider_names:
                try:provider_names[key]=_provider_node_names(provider,config_path)
                except (OSError,UnicodeError,yaml.YAMLError):provider_names[key]=set()
            if value in provider_names[key]:return True
            # A native HTTP provider may already contain a new node that is not
            # in the generator's last local cache; its current filters still apply.
            if provider.get('type')=='http':return True
        return False

    migrated={}
    ordered=sorted(selected.items(),key=lambda item: 0 if item[0] in groups else 1 if item[0] not in aliases else 2)
    for previous,value in ordered:
        name=_group_alias(previous,aliases,groups)
        value=_group_alias(value,aliases,groups)
        if name is None or value is None or name==value:continue
        if name in groups:
            if not valid_candidate(name,value):continue
        elif previous in aliases:
            continue
        if name not in migrated:migrated[name]=value
    return migrated


def publish(root,settings,path):
    profile=deployed_profile(settings,root)
    app=Path(settings['client']['app_dir'])
    target=app/'profiles'/f"{profile['id']}.yaml"
    data=yaml.safe_load(Path(path).read_text(encoding='utf-8')) or {}
    aliases=(data.get('x-flclash-unified') or {}).get('group-aliases') or {}
    old=profile.get('selected_map')
    selected=migrated=None
    if old and aliases:
        try:
            selected=json.loads(old) if isinstance(old,str) else old
            if not isinstance(selected,dict):raise ValueError()
            migrated=migrate_selected_map(selected,data,path)
        except (TypeError,ValueError):
            raise LocalError('flclash_selected_map_invalid') from None
    plan=_provider_cache_plan(settings,path,profile['id'])
    if not target.is_file():raise LocalError('flclash_project_profile_file_missing')
    original_profile=target.read_bytes()
    new_profile=Path(path).read_bytes()
    stamp=time.strftime('%Y%m%d-%H%M%S')+'-'+secrets.token_hex(3)
    backup=Path(root)/'backups'/('apply-'+stamp)
    backup.mkdir(parents=True)
    (backup/'profile.yaml').write_bytes(original_profile)
    previous=Path(root)/'state'/'deployment.json'
    previous_content=previous.read_bytes() if previous.exists() else None
    if previous_content is not None:(backup/'deployment.json').write_bytes(previous_content)
    restore={'profile_id':profile['id'],'target':str(target)}
    if 'selected_map' in profile:restore['selected_map']=profile['selected_map']
    (backup/'restore.json').write_text(json.dumps(restore,indent=2),encoding='utf-8')
    caches={cache:(cache.read_bytes() if cache.exists() else None)
            for cache,source in plan if source is not None}
    for index,content in enumerate(caches.values()):
        if content is not None:(backup/('cache-'+str(index))).write_bytes(content)
    selection_changed=False
    try:
        for cache,source in plan:
            if source is not None:_atomic_bytes(cache,source.read_bytes())
        if target.read_bytes()!=original_profile:raise LocalError('flclash_profile_changed_during_publish')
        _atomic_bytes(target,new_profile)
        if migrated is not None and migrated!=selected:
            with closing(sqlite3.connect(app/'database.sqlite')) as conn:
                with conn:
                    conn.execute('UPDATE profiles SET selected_map=? WHERE id=?',
                                 (json.dumps(migrated,ensure_ascii=False),profile['id']))
            selection_changed=True
        content=json.dumps({'profile_id':profile['id'],'config':str(path),'backup':str(backup)},indent=2)
        _atomic_bytes(previous,content.encode('utf-8'))
    except Exception as error:
        try:
            # Preserve a concurrently edited profile; restore our own writes only.
            if target.read_bytes()==new_profile:_atomic_bytes(target,original_profile)
            for cache,content in caches.items():
                if content is None:
                    if cache.exists():cache.unlink()
                else:_atomic_bytes(cache,content)
            if selection_changed:
                with closing(sqlite3.connect(app/'database.sqlite')) as conn:
                    with conn:conn.execute('UPDATE profiles SET selected_map=? WHERE id=?',(old,profile['id']))
            if previous_content is not None:_atomic_bytes(previous,previous_content)
            elif previous.exists():previous.unlink()
        except Exception:
            raise LocalError('flclash_publish_recovery_failed') from None
        if isinstance(error,LocalError):raise error
        raise LocalError('flclash_publish_failed') from None
    return {'published':True,'provider_files':len(plan),'reload_required':True,
            'profile_id_preserved':True,'profile_label_preserved':True}


def original_integrity(root,settings):
    initial=Path((Path(root)/'initial-backup.txt').read_text(encoding='utf-8'))
    hashes=json.loads((initial/'original-yaml-hashes.json').read_text(encoding='utf-8'))
    app=Path(settings['client']['app_dir'])
    originals={k:v for k,v in hashes.items() if k.startswith('profiles/')}
    matched=sum((app/k).exists() and hashlib.sha256((app/k).read_bytes()).hexdigest()==v for k,v in originals.items())
    return {'original_profiles':len(originals),'unchanged_profiles':matched,'all_unchanged':matched==len(originals)}
