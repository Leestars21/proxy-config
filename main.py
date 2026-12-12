"""Private, repeatable local commands. No raw config is printed."""
from __future__ import annotations
import argparse
from contextlib import contextmanager
from datetime import datetime
import getpass
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import sys
import yaml
from client import Core, LocalError, original_integrity, publish, stage_provider_cache, validate
from sources import initialize_settings, load_json, save_json, update_sources

CODE_ROOT=Path(__file__).resolve().parent
ROOT=Path(os.environ.get('FLCLASH_UNIFIED_DATA_DIR',str(CODE_ROOT/'data'))).expanduser().resolve()
APP=Path.home()/'AppData/Roaming/com.follow/clash'
sys.stdout.reconfigure(encoding='utf-8')

def output(data):
    print(json.dumps(data,ensure_ascii=False,indent=2))

@contextmanager
def lock():
    import msvcrt
    ROOT.mkdir(parents=True,exist_ok=True)
    with (ROOT/'runtime.lock').open('a+b') as handle:
        handle.seek(0);handle.write(b'0');handle.flush();handle.seek(0)
        try:msvcrt.locking(handle.fileno(),msvcrt.LK_NBLCK,1)
        except OSError:raise LocalError('another_command_is_running') from None
        try:yield
        finally:
            handle.seek(0);msvcrt.locking(handle.fileno(),msvcrt.LK_UNLCK,1)

def settings():
    config=initialize_settings(ROOT,APP)
    if not config.get('output_dir'):
        config['output_dir']=str(CODE_ROOT/'output')
    templates=config.setdefault('templates',{})
    templates.setdefault('policy',str(CODE_ROOT/'templates'/'policy.json'))
    templates.setdefault('rules',str(CODE_ROOT/'templates'/'rules.json'))
    return config

def backup(config):
    stamp=datetime.now().strftime('%Y%m%d-%H%M%S')+'-'+secrets.token_hex(2)
    target=ROOT/'backups'/('manual-'+stamp)
    target.mkdir(parents=True)
    app=Path(config['client']['app_dir'])
    shutil.copytree(app,target/'flclash',ignore=shutil.ignore_patterns('FlClash.lock'))
    src=sqlite3.connect('file:'+(app/'database.sqlite').as_posix()+'?mode=ro',uri=True)
    dest=sqlite3.connect(target/'database-consistent.sqlite')
    src.backup(dest);src.close();dest.close()
    for name in ['settings.json','state','providers']:
        item=ROOT/name
        if item.is_dir():shutil.copytree(item,target/name)
        elif item.exists():shutil.copy2(item,target/name)
    return {'backup':str(target),'complete':True}

def build(config,apply=False):
    from generator import generate
    records=load_json(ROOT/'state'/'nodes.json',[])
    enabled={str(s['id']) for s in config['sources'] if s.get('enabled',True)}
    records=[r for r in records if r['source_id'] in enabled]
    if not records:raise LocalError('no_valid_nodes_run_init_or_update')
    path=generate(ROOT,config,records)
    result=validate(ROOT,config,path)
    if not result.get('core_parse'):raise LocalError('core_validation_failed')
    save_json(ROOT/'state'/'validated.json',{'config':str(path),'validation':result})
    if apply:
        result['deployment']=publish(ROOT,config,path)
    next_steps=(['在 FlClash 选择本配置并重新加载。'] if apply else
                ['首次使用：在 FlClash 软件里从文件导入这份 YAML；已有配置时更新该文件。',
                 ('文件型模式：菜单 13 补齐 Provider 缓存，再在 FlClash 选择本配置并重新加载。'
                  if config.get('output_provider_mode', 'inline') == 'file' else
                  '本地 Provider 快照已内嵌，直接在 FlClash 选择本配置并重新加载；无需先补齐文件型 Provider 缓存。')])
    return {'generated':str(path),'validation':result,
            'integrity':original_integrity(ROOT,config),'next_steps':next_steps}

def source_validator(config):
    def check(source,payload,records):
        from native_topology import source_validation_config
        home=ROOT/'runtime'/'source-check'
        home.mkdir(parents=True,exist_ok=True)
        data=source_validation_config(source,payload,records)
        (home/'config.yaml').write_text(yaml.safe_dump(data,allow_unicode=True,sort_keys=False),encoding='utf-8')
        try:
            with Core(config['client']['core_exe'],home,ROOT) as core:
                core.call('config.setup',{'selected-map':{},'options':{}})
            return True
        except LocalError:return False
    return check

def rollback(config,backup_path=None):
    deployment=load_json(ROOT/'state'/'deployment.json',{})
    location=Path(backup_path or deployment.get('backup',''))
    if not location.is_absolute() or not (location/'restore.json').exists():
        raise LocalError('no_project_deployment_backup')
    restore=load_json(location/'restore.json',{})
    previous=location/'profile.yaml'
    if not previous.exists():raise LocalError('backup_profile_missing')
    validate(ROOT,config,previous)
    stage_provider_cache(config,previous,restore['profile_id'])
    shutil.copy2(previous,restore['target'])
    if 'selected_map' in restore:
        conn=sqlite3.connect(Path(config['client']['app_dir'])/'database.sqlite')
        try:
            with conn:conn.execute('UPDATE profiles SET selected_map=? WHERE id=?',
                                  (restore['selected_map'],restore['profile_id']))
        finally:conn.close()
    prior=location/'deployment.json'
    if prior.exists():shutil.copy2(prior,ROOT/'state'/'deployment.json')
    return {'restored_project_profile':True,'reload_required':True,
            'original_profiles':original_integrity(ROOT,config)}

def stats(config):
    records=load_json(ROOT/'state'/'nodes.json',[])
    enabled={str(s['id']) for s in config['sources'] if s.get('enabled',True)}
    records=[r for r in records if r['source_id'] in enabled]
    states=load_json(ROOT/'state'/'source_status.json',{})
    return {'sources':[{'id':s['id'],'enabled':s.get('enabled',True),
                       'status':states.get(str(s['id']),{}).get('status','not_checked'),
                       'nodes':sum(r['source_id']==str(s['id']) for r in records)} for s in config['sources']],
            'nodes':len(records),'regions':{c:sum(r['region']==c for r in records) for c in ['JP','US','SG','HK','TW','KR','EU','OTHER','UNKNOWN']},
            'protocols':{p:sum(r['protocol']==p for r in records) for p in sorted({r['protocol'] for r in records})},
            'integrity':original_integrity(ROOT,config)}

def add_source(config,kind='url'):
    name=input('机场名称（不含账户或凭据）：').strip()
    if not name:raise LocalError('source_name_required')
    source={'id':'source-'+secrets.token_hex(5),'name':name,'kind':kind,'enabled':True,'interval':3600,'provider_mode':'auto'}
    if kind=='url':source['url']=getpass.getpass('订阅 URL（隐藏输入，仅本机保存）：').strip()
    else:source['path']=input('本地 YAML 绝对路径：').strip().strip('"')
    config['sources'].append(source)
    save_json(ROOT/'settings.json',config)
    return {'added_source_id':source['id'],'run_update':True}

def menu():
    actions={'1':'init','2':'update','3':'generate','4':'stats','5':'validate','6':'test',
             '7':'backup','8':'rollback','9':'add-source','10':'add-node','11':'disable','12':'enable','13':'apply','14':'verify','15':'sync-verge','16':'update-verge','17':'rollback-verge','18':'discover-candidates','19':'enable-native-updates','20':'refresh-providers','21':'provider-status'}
    full_menu=False
    while True:
        print('\n多机场统一代理（本机私密运行）')
        if full_menu:
            print('1 初始化  2 仅更新生成  3 仅生成  4 统计  5 校验\n6 抽样节点检测  7 完整备份  8 回滚 FlClash  9 添加机场  10 添加独立节点文件\n11 禁用机场  12 启用机场  13 应用到 FlClash  14 抽样实际验收\n15 同步到 Clash Verge  16 更新并同步 Clash Verge  17 回滚 Clash Verge\n18 分批发现三地链式候选（每次最多12个，完成后自动生成）\n19 启用原生订阅自动更新  20 立即更新HTTP订阅  21 查看内核更新状态\n99 返回常用菜单  0 退出')
        else:
            print('19 接入原生自动更新（仅首次；默认每3600秒）\n20 立即更新订阅  21 查看更新状态\n16 兼容来源更新／来源变更后重新同步\n4 查看统计  9 添加机场  10 添加独立节点文件\n90 更多功能  0 退出')
        print('Verge 同步成功后：订阅页右键项目配置 -> 使用；不需要手动复制。')
        value=input('请选择：').strip()
        if value=='0':return
        if value=='90':full_menu=True;continue
        if value=='99':full_menu=False;continue
        action=actions.get(value)
        if not action:continue
        source=input('机场 ID（从统计中复制）：').strip() if action in {'disable','enable'} else None
        run(argparse.Namespace(command=action,source=source,apply=False,path=None,
                               limit=12 if action=='discover-candidates' else 30,menu_mode=True,
                               retry_failed=False,region=None,front_id=None))


def menu_output(command,result):
    if command in {'sync-verge','update-verge','enable-native-updates'}:
        sync=result.get('sync',result)
        if command=='update-verge':
            sources=result['sources']['sources']
            ok=sum(s.get('status')=='ok' for s in sources)
            stale=sum(s.get('status')=='stale' for s in sources)
            unavailable=sum(s.get('status')=='unavailable' for s in sources)
            print(f'订阅处理完成：成功 {ok}，保留旧数据 {stale}，无有效数据 {unavailable}。')
        if sync.get('registration_required'):
            print('provider 已自动准备。首次还需在 Verge 导入这一份配置：')
            print(sync['config_to_import'])
            print('名称设为“多机场统一代理-ClashVerge”，然后使用。以后不用重复导入。')
        else:
            print(f"已同步到 Clash Verge，provider 文件 {sync['provider_files']} 份，应用前备份已保存。")
            print('最后一步：Verge 订阅页右键项目配置 -> 使用。当前已选中时也可点“重新激活订阅”。')
            print('无需手动复制或重新导入。尚未验证本次真实网络效果。')
    elif command=='rollback-verge':
        print('已恢复上次同步前的项目配置。请在 Verge 订阅页右键项目配置 -> 使用。')
    elif command=='discover-candidates':
        report=result['detection']
        print(f"本批检测 {report['attempted']}：通过 {report['passed']}，失败 {report['failed']}，尚未检测 {report['remaining_unmeasured']}。")
        for region,label in [('JP','日本'),('US','美国'),('SG','新加坡')]:
            if region in report['regions']:
                counts=report['regions'][region]
                print(f"{label}：通过 {counts['passed']}，失败 {counts['failed']}，未测 {counts['unmeasured']}，不适合重新组合 {counts['not_suitable']}。")
        if report.get('gui_selection_read'):
            print('本批按 Clash Verge 当前前置检测；检测不修改客户端选择。')
        else:
            print('未取得客户端当前前置，本批使用独立检测前置；不能视为当前界面的链路结果。')
        print('检测后配置已重新生成。选择15同步，随后在Verge重新激活；重复18继续未测候选。')
    elif command in {'refresh-providers','provider-status'}:
        print(f"内核HTTP订阅 {len(result['providers'])} 个；默认周期 {result['automatic_interval_seconds']} 秒。")
        if command=='refresh-providers':print(f"本次更新：成功 {result['updated']}，失败 {result['failed']}。失败时检查上次有效节点，不会重写自定义配置。")
        for row in result['providers']:
            print(f"{row['provider_id']}：节点 {row['nodes']}，状态 {row.get('error_category','已加载' if row['loaded'] else '未加载')}。")
        print('本地转换来源与严格出口候选仍通过16／18维护。')
    else:
        output(result)

def run(args):
    try:
        with lock():
            config=settings()
            command=args.command
            if command=='init':
                result={'sources':update_sources(ROOT,config,fetch=False,validator=source_validator(config)),'build':build(config)}
            elif command=='update':
                result={'sources':update_sources(ROOT,config,args.source,fetch=True,validator=source_validator(config)),'build':build(config,args.apply)}
            elif command=='generate':result=build(config,args.apply)
            elif command=='apply':
                state=load_json(ROOT/'state'/'validated.json',{})
                if not state.get('config'):raise LocalError('generate_first')
                validate(ROOT,config,state['config'])
                result=publish(ROOT,config,state['config'])
            elif command=='validate':
                state=load_json(ROOT/'state'/'validated.json',{})
                generated=load_json(ROOT/'state'/'generation.json',{})
                path=args.path or generated.get('configuration') or state.get('config') or ROOT/'多机场统一代理.yaml'
                result=validate(ROOT,config,path)
                if not result.get('core_parse'):raise LocalError('core_validation_failed')
                save_json(ROOT/'state'/'validated.json',{'config':str(path),'validation':result})
            elif command=='export-verge':
                from verge_export import export_verge
                state=load_json(ROOT/'state'/'validated.json',{})
                if not state.get('config'):raise LocalError('generate_first')
                result=export_verge(ROOT,config,Path(state['config']))
            elif command in {'sync-verge','update-verge'}:
                from verge_client import sync_verge
                source_result=None
                if command=='update-verge':
                    source_result=update_sources(ROOT,config,args.source,fetch=True,validator=source_validator(config))
                    build(config)
                state=load_json(ROOT/'state'/'validated.json',{})
                if not state.get('config'):raise LocalError('generate_first')
                synced=sync_verge(ROOT,config,Path(state['config']))
                result={'sources':source_result,'sync':synced} if source_result is not None else synced
            elif command=='rollback-verge':
                from verge_client import rollback_verge
                result=rollback_verge(ROOT,config)
            elif command=='verge-status':
                from verge_client import status
                result=status(ROOT,config)
            elif command=='enable-native-updates':
                from maintenance import backup_configuration
                from verge_client import sync_verge
                snapshot=backup_configuration(ROOT,config)
                updates=config.setdefault('provider_updates',{})
                updates.update(mode='native-http',interval=3600)
                config.setdefault('display',{})['compact_names']=True
                for source in config['sources']:
                    if source.get('interval') in (None,86400):source['interval']=3600
                    source.setdefault('provider_mode','auto')
                save_json(ROOT/'settings.json',config)
                update_sources(ROOT,config,fetch=False,validator=source_validator(config))
                built=build(config)
                state=load_json(ROOT/'state'/'validated.json',{})
                result={'backup':snapshot,'build':built,'sync':sync_verge(ROOT,config,Path(state['config']))}
            elif command in {'refresh-providers','provider-status'}:
                from provider_control import native_status
                result=native_status(ROOT,config,update=command=='refresh-providers',
                                    client=getattr(args,'client','verge'),source=args.source)
            elif command=='stats':result=stats(config)
            elif command=='backup':result=backup(config)
            elif command=='backup-current':
                from maintenance import backup_configuration
                result=backup_configuration(ROOT,config)
            elif command=='rollback':result=rollback(config,args.path)
            elif command in {'add-source','add-node'}:result=add_source(config,'url' if command=='add-source' else 'file')
            elif command in {'disable','enable'}:
                matches=[s for s in config['sources'] if str(s['id'])==args.source]
                if len(matches)!=1:raise LocalError('source_id_not_found')
                matches[0]['enabled']=command=='enable'
                save_json(ROOT/'settings.json',config)
                result={'source_id':args.source,'enabled':command=='enable','regenerate_required':True}
            elif command in {'test','verify'}:
                from verification import verify_network
                result=verify_network(ROOT,config,limit=args.limit,full=command=='verify')
            elif command=='discover-candidates':
                from candidate_detection import detect_candidates
                from verge_client import current_front_id
                explicit=getattr(args,'front_id',None)
                current=None if explicit else current_front_id(ROOT,config)
                report=detect_candidates(ROOT,config,limit=args.limit,regions=getattr(args,'region',None),
                    retry_failed=getattr(args,'retry_failed',False),front_id=explicit or current)
                report['gui_selection_read']=current is not None
                report['front_selection']='current_verge' if current else ('explicit' if explicit else report['front_selection'])
                save_json(ROOT/'state'/'candidate-detection-report.json',report)
                result={'detection':report,'build':build(config)}
            else:raise LocalError('unknown_command')
            if getattr(args,'menu_mode',False):menu_output(command,result)
            else:output(result)
    except Exception as error:
        code=str(error) if isinstance(error,LocalError) else type(error).__name__
        if isinstance(error,ValueError) and str(error).startswith('GEN_') and str(error).replace('_','').isalnum():code=str(error)
        import traceback
        frames=traceback.extract_tb(error.__traceback__)
        report={'success':False,'error_category':code,
                'location':Path(frames[-1].filename).name+':'+str(frames[-1].lineno) if frames else None,
                'details':'原始异常与敏感参数未输出；原配置未回滚或删除。'}
        if code in {'local_controller_pipe_error_2','local_controller_unavailable','native_provider_controller_request_failed'}:
            report['details']='本机内核控制接口尚不可用；此查询没有修改配置。请先在客户端重新激活本项目，再查看状态；16仍可手动更新兼容来源。'
        if code=='front_detection_incomplete':
            report['details']='前置检测达到时间预算或批次超时，尚有未测候选；不能据此判断全部前置不可达。可稍后重试，或用 --front-id 指定合格前置。脱敏进度保存在 state/candidate-detection-report.json。'
        if code=='import_profile_in_flclash_first':
            report['details']='FlClash 中尚未登记唯一的项目配置；13 只应用已导入条目，不会自动创建条目。'
            state=load_json(ROOT/'state'/'validated.json',{})
            generated=load_json(ROOT/'state'/'generation.json',{})
            report['config_to_import']=str(state.get('config') or generated.get('configuration') or ROOT/'多机场统一代理.yaml')
            report['required_profile_name']=config['client'].get('profile_name','多机场统一代理')
            report['next_steps']=[
                '打开 FlClash 软件，在配置管理中通过文件导入上面的 YAML；无需填写订阅 URL。',
                '将显示名称设为 required_profile_name，确保只保留一条同名项目配置。',
                '回到这个菜单重新选 13，然后到 FlClash 选择项目配置并重新加载。',
                '生成已经成功时，不需要重复选 3。']
        output(report)
        return 1
    return 0

if __name__=='__main__':
    parser=argparse.ArgumentParser(description='本机私密的多机场统一代理维护')
    parser.add_argument('command',nargs='?',default='menu',choices=['menu','init','update','generate','validate','stats','backup','backup-current','rollback','add-source','add-node','disable','enable','apply','test','verify','export-verge','sync-verge','update-verge','rollback-verge','verge-status','discover-candidates','enable-native-updates','refresh-providers','provider-status'])
    parser.add_argument('--source');parser.add_argument('--apply',action='store_true');parser.add_argument('--path');parser.add_argument('--limit',type=int)
    parser.add_argument('--region',action='append',choices=['JP','US','SG'])
    parser.add_argument('--retry-failed',action='store_true');parser.add_argument('--front-id')
    parser.add_argument('--client',choices=['verge','flclash'],default='verge')
    args=parser.parse_args()
    if args.limit is None:args.limit=12 if args.command=='discover-candidates' else 30
    if args.command=='menu':menu()
    else:sys.exit(run(args))
