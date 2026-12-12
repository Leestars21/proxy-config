"""Redacted local-controller status and manual native subscription updates."""
from pathlib import Path
from datetime import datetime
from urllib.parse import quote, urlsplit
import requests
import yaml

from client import LocalError
from sources import load_json


def _controller(root, settings, client="verge"):
    if client == "verge":
        from verge_client import home_dir, _read_profiles, find_profile, _safe_child
        home = home_dir(settings)
        metadata = _read_profiles(home)
        item = find_profile(root, settings, home, metadata)
        if metadata.get("current") != item["uid"]:
            raise LocalError("activate_project_profile_first")
        path = _safe_child(home, "clash-verge.yaml")
    else:
        path = Path(settings["client"]["app_dir"]) / "config.yaml"
    try:
        config = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
        if client == 'flclash' and '统一代理' not in {g.get('name') for g in config.get('proxy-groups',[])}:
            raise LocalError('activate_project_profile_first')
        address = config.get("external-controller", "")
        if not address and config.get('external-controller-pipe'):
            from local_controller import controller_session
            endpoint='npipe:'+str(config['external-controller-pipe'])
            probe=controller_session(endpoint)
            probe.close()
            return endpoint,str(config.get('secret',''))
        parsed = urlsplit(address if "://" in address else "http://" + address)
        if parsed.scheme not in {"http", "https"} or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError()
        if parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment or not parsed.port:
            raise ValueError()
        return parsed.scheme + "://" + parsed.netloc, str(config.get("secret", ""))
    except LocalError:
        raise
    except Exception:
        raise LocalError("local_controller_unavailable") from None


def native_status(root, settings, update=False, client="verge", source=None):
    endpoint, secret = _controller(root, settings, client)
    if endpoint.startswith('npipe:'):
        from local_controller import controller_session
        session=controller_session(endpoint)
    else:session = requests.Session()
    session.trust_env = False
    session.headers["Authorization"] = "Bearer " + secret
    state = load_json(Path(root) / "state/validated.json", {})
    try:
        config = yaml.safe_load(Path(state["config"]).read_text(encoding="utf-8"))
        managed = {k for k, v in config.get("proxy-providers", {}).items() if v.get("type") == "http"}
        if source:
            from generator import _safe_component
            managed = {k for k in managed if k.startswith(_safe_component(source) + "-")}
        response = session.get(endpoint + "/providers/proxies", timeout=8)
        response.raise_for_status()
        providers = response.json().get("providers", {})
        rows = []
        for name in sorted(managed):
            row = {"provider_id": name, "loaded": name in providers}
            if update and name not in providers:
                row.update(updated=False,error_category='provider_not_loaded_reactivate_project')
            if update and name in providers:
                try:
                    updated = session.put(endpoint + "/providers/proxies/" + quote(name, safe=""), timeout=35)
                    row["updated"] = updated.status_code < 400
                    if not row["updated"]:row["error_category"] = "http_" + str(updated.status_code)
                except requests.Timeout:
                    row.update(updated=False, error_category="provider_update_timeout")
                except requests.RequestException:
                    row.update(updated=False, error_category="provider_update_request_failed")
            live = providers.get(name, {})
            row["nodes"] = len(live.get("proxies", []))
            try:row["last_update"] = datetime.fromisoformat(str(live.get("updatedAt", "")).replace('Z','+00:00')).isoformat()
            except ValueError:row["last_update"] = None
            rows.append(row)
        if update:
            fresh=session.get(endpoint+"/providers/proxies",timeout=8)
            if fresh.status_code < 400:
                current=fresh.json().get('providers',{})
                for row in rows:
                    if row['provider_id'] in current:row['nodes']=len(current[row['provider_id']].get('proxies',[]))
        return {"client": client, "automatic_interval_seconds": settings.get("provider_updates", {}).get("interval", 3600),
                "providers": rows, "manual_update_requested": update,
                "updated": sum(row.get("updated") is True for row in rows),
                "failed": sum(row.get("updated") is False for row in rows),
                "configuration_regenerated": False, "local_controller_only": True}
    except requests.HTTPError as error:
        code=error.response.status_code if error.response is not None else 0
        raise LocalError('local_controller_http_'+str(code) if code else 'native_provider_controller_request_failed') from None
    except requests.ConnectionError as error:
        import re
        code=str(error)
        if re.fullmatch(r'local_controller_pipe_error_\d+',code):raise LocalError(code) from None
        raise LocalError('native_provider_controller_request_failed') from None
    except (requests.RequestException, ValueError, KeyError, OSError):
        raise LocalError("native_provider_controller_request_failed") from None
    finally:
        session.close()
