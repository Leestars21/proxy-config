"""Pure local node classification; connection dictionaries are never logged."""
from __future__ import annotations

import copy
import hashlib
import json
import re
import unicodedata
from typing import Any

PROTOCOLS = {
    'ss': 'Shadowsocks', 'shadowsocks': 'Shadowsocks', 'ssr': 'ShadowsocksR',
    'vmess': 'VMess', 'vless': 'VLESS', 'trojan': 'Trojan',
    'hysteria': 'Hysteria', 'hysteria2': 'Hysteria2', 'hy2': 'Hysteria2',
    'socks5': 'SOCKS5', 'http': 'HTTP', 'anytls': 'AnyTLS', 'tuic': 'TUIC',
    'wireguard': 'WireGuard', 'ssh': 'SSH', 'snell': 'Snell', 'mieru': 'Mieru',
}


def _region_token_pattern(tokens: str) -> str:
    alternatives = tokens.split('|')
    wide_letters = str.maketrans({letter: chr(ord(letter) + 0xFEE0) for letter in 'abcdefghijklmnopqrstuvwxyz'})
    alternatives += [token.translate(wide_letters) for token in alternatives[:]]
    words = '|'.join(re.escape(token).replace(r'\ ', r'\s*') for token in alternatives)
    # Keep these boundaries compatible with RE2 and match raw full-width names
    # in HTTP providers, where the kernel does not normalize their labels.
    # The left boundary consumes its separator. Embedded provider filters must
    # leave the prefix's final separator available to this pattern.
    return r'(?i)(?:^|[^a-zａ-ｚ])(?:' + words + r')[0-9０-９]*(?:$|[^a-zａ-ｚ0-9０-９])'


DEFAULT_REGIONS = {
    'JP': [r'🇯🇵', r'日本|东京|東京|大阪|埼玉|京都|名古屋|福冈|福岡|札幌|神户|神戶|神戸|横滨|橫濱|横浜|广岛|廣島|広島|仙台|奈良|冲绳|沖繩|沖縄',
           _region_token_pattern('jp|japan|tokyo|osaka|saitama|kyoto|nagoya|fukuoka|sapporo|kobe|yokohama|hiroshima|sendai|nara|okinawa')],
    'US': [r'🇺🇸', r'美国|美國|洛杉矶|洛杉磯|纽约|紐約|圣何塞|西雅图', _region_token_pattern('us|usa|united states|los angeles|seattle|san jose')],
    'SG': [r'🇸🇬', r'新加坡|狮城|獅城', _region_token_pattern('sg|singapore')],
    'HK': [r'🇭🇰', r'香港', _region_token_pattern('hk|hong kong|hongkong')],
    'TW': [r'🇹🇼', r'台湾|台灣|台北', _region_token_pattern('tw|taiwan|taipei')],
    'KR': [r'🇰🇷', r'韩国|韓國|首尔|首爾', _region_token_pattern('kr|korea|seoul')],
    'EU': [r'🇩🇪|🇬🇧|🇫🇷|🇳🇱|🇮🇹|🇪🇸|🇨🇭|🇸🇪|🇫🇮|🇳🇴|🇵🇱|🇦🇹|🇧🇪|🇮🇪|🇵🇹|🇨🇿|🇩🇰|🇱🇺|🇷🇴|🇮🇸',
           r'德国|德國|英国|英國|法国|法國|荷兰|荷蘭|意大利|西班牙|瑞士|瑞典|芬兰|芬蘭|挪威|波兰|波蘭|奥地利|比利时|爱尔兰|葡萄牙|捷克|丹麦|欧洲|歐洲',
           _region_token_pattern('de|uk|gb|fr|nl|it|es|ch|se|fi|no|pl|at|be|ie|pt|cz|dk|eu|germany|frankfurt|london|paris|amsterdam|europe')],
    'OTHER': [r'🇨🇦|🇦🇺|🇳🇿|🇲🇾|🇹🇭|🇻🇳|🇮🇩|🇵🇭|🇮🇳|🇧🇷|🇿🇦|🇹🇷|🇦🇪|🇷🇺|🇲🇽|🇦🇷',
              r'加拿大|澳大利亚|澳洲|新西兰|马来|馬來|泰国|泰國|越南|印尼|印度|菲律宾|巴西|南非|土耳其|俄罗斯|阿联酋|迪拜|墨西哥',
              _region_token_pattern('ca|canada|au|australia|nz|malaysia|thailand|vietnam|indonesia|india|brazil|russia')],
}
LEGACY_DEFAULT_EXCLUSIONS = [
    r'剩余流量|剩餘流量|套餐到期|到期时间|到期時間|重置剩余|重置剩餘|订阅到期|訂閱到期',
    r'官网|官網|公告|建议[:：]|建議[:：]|放丢失|购买套餐|購買套餐',
    r'(?i)you need update app|please use flclash|please login web|expired|traffic remaining|remaining traffic',
    r'(?i)\bauto\s+\d+(?:\.\d+)?\s*[gmk]b\b',
    r'^(?:\s*[^\w\u3400-\u9fff]*)?(?:流量|到期|重置|有效期|网站|網站|群组|群組|更新订阅|更新訂閱)[:：]',
]
DEFAULT_EXCLUSIONS = [
    LEGACY_DEFAULT_EXCLUSIONS[0],
    r'^(?:\s*[^\w\u3400-\u9fff]*)?(?:官网|官網|公告|建议|建議|购买套餐|購買套餐)\s*(?:[:：]|[】\]\)])',
    r'^(?:\s*[^\w\u3400-\u9fff]*)?(?:官网|官網)\s+https?://',
    r'(?i)^(?:\s*[^\w\u3400-\u9fff]*)?(?:you need update app|please use flclash|please login web)(?:\b|$)',
    r'(?i)^\s*(?:(?:subscription|account|plan)\s+(?:has\s+)?)?expired(?:\s*[:：].*|\s*)$',
    r'(?i)traffic remaining|remaining traffic',
    LEGACY_DEFAULT_EXCLUSIONS[3],
    LEGACY_DEFAULT_EXCLUSIONS[4],
]


def digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                     separators=(',', ':'), default=str).encode('utf-8')).hexdigest()


def connection_hash(proxy: dict) -> str:
    """A secret-derived hash is local only and does not expose raw parameters."""
    return digest({k:v for k,v in proxy.items() if k not in {'name', 'sub-tag'}})


def endpoint_hash(proxy: dict) -> str:
    fields = ('type','server','port','network','sni','servername','username','cipher','flow')
    return digest({k:proxy.get(k) for k in fields if k in proxy})


def safe_display(text: str) -> str:
    text = re.sub(r'https?://\S+', '[官网]', text)
    text = re.sub(r'\b[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}\b', '[账户]', text)
    text = re.sub(r'[\r\n\t]+', ' ', text)
    return text.strip().replace(' | 链JP', '').replace(' | 链US', '').replace(' | 链SG', '')


def validate_proxy(proxy: dict) -> str | None:
    typ = str(proxy.get('type','')).lower()
    if typ not in PROTOCOLS:
        return 'unsupported_or_non_proxy_type'
    if not str(proxy.get('server','')).strip():
        return 'missing_server'
    try:
        port = int(proxy.get('port',0))
    except (TypeError,ValueError):
        return 'invalid_port'
    if not 1 <= port <= 65535:
        return 'invalid_port'
    required = {'vmess':'uuid','vless':'uuid','trojan':'password','ss':'password',
                'shadowsocks':'password','ssr':'password','hysteria2':'password','hy2':'password',
                'anytls':'password'}
    if typ in required and not proxy.get(required[typ]):
        return 'missing_protocol_credential'
    if typ in {'ss','shadowsocks','ssr'} and not proxy.get('cipher'):
        return 'missing_cipher'
    return None


def classification_regions(settings: dict) -> dict[str,list[str]]:
    classification = settings.get('classification') or {}
    mode = classification.get('regions_mode', 'merge')
    if mode not in {'merge', 'replace'}:
        raise ValueError('invalid_classification_regions_mode')
    configured = classification.get('regions') or {}
    if not isinstance(configured, dict):
        raise ValueError('invalid_classification_regions')
    regions = copy.deepcopy(DEFAULT_REGIONS) if mode == 'merge' else {}
    for code, patterns in configured.items():
        if not isinstance(patterns, list) or any(not isinstance(pattern, str) for pattern in patterns):
            raise ValueError('invalid_classification_region_patterns')
        regions[code] = list(dict.fromkeys(regions.get(code, []) + patterns))
    return regions


def classification_exclusions(settings: dict) -> list[str]:
    patterns = (settings.get('classification') or {}).get('exclude_patterns')
    # Initialized settings contain a snapshot of the old defaults. Tighten only
    # that exact snapshot; explicitly customized exclusions keep their meaning.
    if patterns is None or patterns == LEGACY_DEFAULT_EXCLUSIONS:
        return copy.deepcopy(DEFAULT_EXCLUSIONS)
    return list(patterns)


def _region_hits(names: list[str], regions: dict[str,list[str]]) -> list[str]:
    matching_names = [unicodedata.normalize('NFKC', name) for name in names]
    return [code for code, patterns in regions.items()
            if any(re.search(pattern, name) for name in matching_names for pattern in patterns)]


def classify_region(name: str, settings: dict) -> tuple[str,list[str]]:
    hits = _region_hits([name], classification_regions(settings))
    return (hits[0] if len(hits)==1 else 'UNKNOWN',hits)


def extract_attributes(name: str, source: str) -> list[dict]:
    attributes = []
    for prop, pattern in {
        'residential': r'住宅|家宽|家寬|(?i:residential|\bisp\b)',
        'static_ip': r'静态|靜態|(?i:static)',
        'native_ip': r'原生|(?i:native)',
        'direct_route': r'直连|直連',
        'transit_route': r'中转|中轉',
        'dedicated_route': r'专线|專線|(?i:iepl|iplc|cn2)',
    }.items():
        match = re.search(pattern,name)
        if match:
            attributes.append({'property':prop,'value':match.group(),
                               'evidence':'subscription_name','source':source,'verified':False})
    multiplier = re.search(r'(?i)(?:x|×)\s*(\d+(?:\.\d+)?)|(\d+(?:\.\d+)?)\s*倍',name)
    if multiplier:
        attributes.append({'property':'traffic_multiplier','value':multiplier.group(),
                           'evidence':'subscription_name','source':source,'verified':False})
    return attributes


def normalize_source(source: dict, payload: dict | list, previous_records: list,
                     settings: dict) -> tuple[list,list]:
    proxies = payload.get('proxies',[]) if isinstance(payload,dict) else payload
    if not isinstance(proxies,list):
        raise ValueError('invalid_proxy_list')
    previous = [r for r in previous_records if r.get('source_id')==str(source['id'])]
    by_connection = {r.get('connection_hash'):r for r in previous}
    by_endpoint = {}
    for record in previous:
        by_endpoint.setdefault(record.get('endpoint_hash'),[]).append(record)
    seen, records, excluded = {},[],[]
    incoming_hashes = {connection_hash(p) for p in proxies if isinstance(p,dict)}
    reused_ids = set()
    seen_names = set()
    patterns = classification_exclusions(settings)
    overrides = settings.get('overrides',{})
    regions = classification_regions(settings)
    names_by_connection = {}
    for proxy in proxies:
        if not isinstance(proxy, dict) or validate_proxy(proxy):
            continue
        raw_name = str(proxy.get('name', 'unnamed'))
        if any(re.search(pattern, unicodedata.normalize('NFKC', raw_name)) for pattern in patterns):
            continue
        c_hash = connection_hash(proxy)
        names = names_by_connection.setdefault(c_hash, [])
        prior = by_connection.get(c_hash)
        if prior:
            for alias in prior.get('aliases', []) + [prior.get('original_name', raw_name)]:
                if alias not in names:
                    names.append(alias)
        if raw_name not in names:
            names.append(raw_name)
    hits_by_connection = {c_hash: _region_hits(names, regions)
                          for c_hash, names in names_by_connection.items()}
    for proxy in proxies:
        if not isinstance(proxy,dict):
            excluded.append({'source_id':str(source['id']),'original_name':'','reason':'non_mapping_node'})
            continue
        raw_name = str(proxy.get('name','unnamed'))
        c_hash, e_hash = connection_hash(proxy), endpoint_hash(proxy)
        prior = by_connection.get(c_hash)
        if prior is None and len(by_endpoint.get(e_hash,[]))==1:
            candidate = by_endpoint[e_hash][0]
            if candidate.get('connection_hash') not in incoming_hashes and candidate['id'] not in reused_ids:
                prior = candidate
        node_id = prior['id'] if prior else str(source['id'])+'-'+c_hash[:16]
        correction = overrides.get(node_id,{})
        reason = validate_proxy(proxy)
        if correction.get('exclude'):
            reason = 'manual_exclusion'
        elif any(re.search(pattern,unicodedata.normalize('NFKC', raw_name)) for pattern in patterns):
            reason = 'subscription_notice'
        if reason:
            excluded.append({'source_id':str(source['id']),'original_name':raw_name,'reason':reason})
            continue
        if c_hash in seen:
            aliases = seen[c_hash].setdefault('aliases', [])
            if raw_name != seen[c_hash]['original_name'] and raw_name not in aliases:
                aliases.append(raw_name)
            excluded.append({'source_id':str(source['id']),'original_name':raw_name,'reason':'duplicate_connection'})
            continue
        if prior:
            reused_ids.add(prior['id'])
        candidates = hits_by_connection.get(c_hash, [])
        region = candidates[0] if len(candidates) == 1 else 'UNKNOWN'
        if correction.get('region') in set(DEFAULT_REGIONS)|{'UNKNOWN'}:
            region = correction['region']
        protocol = PROTOCOLS[str(proxy.get('type','')).lower()]
        attrs = extract_attributes(raw_name,str(source['name']))
        if correction.get('attributes'):
            attrs.extend(copy.deepcopy(correction['attributes']))
        labels = [a['value']+'(来源标注未验证)' for a in attrs]
        display = safe_display(raw_name)
        name = f"{safe_display(str(source['name']))} | 标{region} | {display} | {protocol}"
        if labels:
            name += ' | '+','.join(labels)
        name += ' | '+node_id.rsplit('-',1)[-1][:7]
        if prior and prior.get('region')==region and prior.get('protocol')==protocol:
            name = prior['name']
        compact = bool(settings.get('display',{}).get('compact_names',False))
        if compact and (not prior or prior.get('naming_version')!='compact-v1'
                        or prior.get('region')!=region or prior.get('protocol')!=protocol):
            short_original = display if len(display)<=48 else display[:45]+'…'
            name = f"{safe_display(str(source['name']))} | {region} | {short_original} | {protocol} | {node_id.rsplit('-',1)[-1][:6]}"
        if correction.get('name'):
            name = safe_display(str(correction['name']))+' | '+node_id.rsplit('-',1)[-1][:7]
        if name in seen_names:
            name += ' | '+node_id
        seen_names.add(name)
        has_dialer = bool(proxy.get('dialer-proxy'))
        single = not has_dialer
        front = single
        front_config = settings.get('front',{})
        if front_config.get('include_sources') and str(source['id']) not in map(str,front_config['include_sources']):
            front = False
        if node_id in front_config.get('exclude_ids',[]):
            front = False
        if correction.get('front') is False:
            front = False
        # Existing source dialers have their own topology. They are preserved
        # separately instead of silently replacing their original front.
        chain = not has_dialer and region in {'JP','US','SG'} and correction.get('chain') is not False
        verification = copy.deepcopy(prior.get('verification',{})) if prior and prior.get('connection_hash')==c_hash else {}
        # Eligibility remains structural so failed or stale network evidence
        # can be retried. The generator separately checks verified exits.
        verified_region = verification.get('exit_region')
        adjusted = copy.deepcopy(proxy)
        adjusted['name'] = name
        record = {
            'id':node_id,'source_id':str(source['id']),'source_name':str(source['name']),
            'original_name':raw_name,'name':name,'region':region,'protocol':protocol,
            'proxy':adjusted,'single':single,'front':front,'chain':chain,'attributes':attrs,
            'verification':verification,'connection_hash':c_hash,'endpoint_hash':e_hash,
            'region_evidence':{'kind':'manual_override' if correction.get('region') else 'subscription_name',
                               'claimed_region':region,'matches':candidates,'verified':False},
            'entry_region':{'value':'UNKNOWN','verified':False},
            'exit_region':{'value':verified_region or 'UNKNOWN','verified':bool(verified_region)},
            'inherited_dialer':has_dialer,'chain_requires_dialer_override':has_dialer,
        }
        if compact:record['naming_version']='compact-v1'
        if prior and prior.get('name')!=name:
            record['previous_normalized_names']=list(dict.fromkeys(prior.get('previous_normalized_names',[])+[prior['name']]))
        elif prior and prior.get('previous_normalized_names'):
            record['previous_normalized_names']=copy.deepcopy(prior['previous_normalized_names'])
        aliases = [alias for alias in names_by_connection.get(c_hash, []) if alias != raw_name]
        if aliases:
            record['aliases'] = aliases
        if prior and prior.get('original_name')!=raw_name:
            record['aliases'] = list(dict.fromkeys(record.get('aliases', []) + prior.get('aliases', []) + [prior['original_name']]))
            record['renamed'] = True
        if prior and prior.get('connection_hash')!=c_hash:
            record['connection_changed'] = True
        seen[c_hash]=record
        records.append(record)
    return records,excluded
