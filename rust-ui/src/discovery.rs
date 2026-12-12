//! Read-only client discovery. Private subscription material remains inside the process.
use crate::identity::text;
use crate::sources::{self, Operation};
use rusqlite::{Connection, OpenFlags};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

const MAX_METADATA_BYTES: u64 = 5_000_000;
const MAX_PROFILES: usize = 10_000;

fn cell(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<Value> {
    use rusqlite::types::ValueRef;
    Ok(match row.get_ref(column)? {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(value) => json!(value.to_string()),
        ValueRef::Real(value) => json!(value.to_string()),
        ValueRef::Text(value) => json!(String::from_utf8_lossy(value)),
        ValueRef::Blob(_) => Value::Null,
    })
}

fn flclash_rows(home: &Path) -> Result<Vec<Value>, String> {
    let database = home.join("database.sqlite");
    if !database.is_file() {
        return Ok(Vec::new());
    }
    let connection = Connection::open_with_flags(
        database,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| "client_metadata_unreadable".to_string())?;
    connection
        .busy_timeout(std::time::Duration::from_secs(2))
        .map_err(|_| "client_metadata_unreadable".to_string())?;
    let mut statement = connection
        .prepare("SELECT id,type,label,url FROM profiles LIMIT 10001")
        .map_err(|_| "client_metadata_unreadable".to_string())?;
    let rows = statement.query_map([], |row| Ok(json!({"id":cell(row,0)?,"type":cell(row,1)?,"label":cell(row,2)?,"url":cell(row,3)?})))
        .map_err(|_| "client_metadata_unreadable".to_string())?;
    let rows = rows
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "client_metadata_unreadable".to_string())?;
    if rows.len() > MAX_PROFILES {
        return Err("client_profile_count_limit".into());
    }
    Ok(rows)
}

fn verge_rows(home: &Path) -> Result<Vec<Value>, String> {
    let path = home.join("profiles.yaml");
    if !path.is_file() {
        return Ok(Vec::new());
    }
    if std::fs::metadata(&path)
        .map_err(|_| "client_metadata_unreadable".to_string())?
        .len()
        > MAX_METADATA_BYTES
    {
        return Err("client_metadata_oversized".into());
    }
    let raw =
        std::fs::read_to_string(path).map_err(|_| "client_metadata_unreadable".to_string())?;
    let metadata: Value = serde_yaml::from_str(raw.trim_start_matches('\u{feff}'))
        .map_err(|_| "client_metadata_invalid".to_string())?;
    let rows: Vec<_> = metadata["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| item.is_object() && ["local", "remote"].contains(&text(item, "type")))
        .cloned()
        .collect();
    if rows.len() > MAX_PROFILES {
        return Err("client_profile_count_limit".into());
    }
    Ok(rows)
}

fn rows(client: &str, home: &Path) -> Result<Vec<Value>, String> {
    match client {
        "flclash" => flclash_rows(home),
        "verge" => verge_rows(home),
        _ => Err("client_not_found".into()),
    }
}

fn env_path(name: &str, fallback: Option<&str>) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            let profile = std::env::var_os("USERPROFILE").filter(|value| !value.is_empty())?;
            let suffix = match name {
                "LOCALAPPDATA" => "AppData/Local",
                "APPDATA" => "AppData/Roaming",
                _ => return None,
            };
            Some(PathBuf::from(profile).join(suffix))
        })
        .or_else(|| fallback.map(PathBuf::from))
}

fn install_dirs() -> Vec<PathBuf> {
    let roots = [
        env_path("ProgramFiles", Some(r"C:\Program Files")),
        env_path("LOCALAPPDATA", None).map(|path| path.join("Programs")),
    ];
    let mut result = Vec::new();
    for root in roots.into_iter().flatten() {
        for name in [
            "FlClash",
            "Clash Verge",
            "Clash Verge Rev",
            "office91",
            "office92",
        ] {
            result.push(root.join(name));
        }
    }
    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        use winreg::RegKey;
        for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
            let root = RegKey::predef(hive);
            for path in [
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
                r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            ] {
                let Ok(key) = root.open_subkey(path) else {
                    continue;
                };
                for name in key.enum_keys().filter_map(Result::ok) {
                    let Ok(item) = key.open_subkey(name) else {
                        continue;
                    };
                    let display = item
                        .get_value::<String, _>("DisplayName")
                        .unwrap_or_default()
                        .to_lowercase();
                    if display.contains("flclash") || display.contains("clash verge") {
                        if let Ok(location) = item.get_value::<String, _>("InstallLocation") {
                            if !location.trim().is_empty() {
                                result.push(PathBuf::from(location));
                            }
                        }
                    }
                }
            }
        }
    }
    let mut seen = HashSet::new();
    result.retain(|path| seen.insert(path.clone()));
    result
}

fn find_file(paths: &[PathBuf], names: &[&str]) -> Option<PathBuf> {
    paths
        .iter()
        .flat_map(|path| names.iter().map(move |name| path.join(name)))
        .find(|path| path.is_file())
}

fn discover(config_dirs: &Value, installs: &[PathBuf]) -> Result<Value, String> {
    let roaming = env_path("APPDATA", None);
    let mut output = Vec::new();
    for (id, name, defaults) in [
        (
            "flclash",
            "FlClash",
            roaming.as_ref().map(|path| vec![
                path.join("com.follow/clash"),
                path.join("com.follow/flclash"),
            ]).unwrap_or_default(),
        ),
        (
            "verge",
            "Clash Verge Rev",
            roaming.as_ref().map(|path| vec![
                path.join("io.github.clash-verge-rev.clash-verge-rev"),
                path.join("clash-verge"),
            ]).unwrap_or_default(),
        ),
    ] {
        let directories = if let Some(path) = config_dirs[id]
            .as_str()
            .filter(|value| !value.trim().is_empty())
        {
            vec![PathBuf::from(path)]
        } else if let Some(paths) = config_dirs[id].as_array().filter(|paths| !paths.is_empty()) {
            paths
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect()
        } else {
            defaults
        };
        if directories.is_empty() {
            return Err("client_config_dirs_invalid".into());
        }
        let metadata_name = if id == "flclash" {
            "database.sqlite"
        } else {
            "profiles.yaml"
        };
        let home = directories
            .iter()
            .find(|path| path.join(metadata_name).is_file())
            .unwrap_or(&directories[0]);
        let mut probes = vec![home.clone(), home.join("bin")];
        probes.extend_from_slice(installs);
        let cores: &[&str] = if id == "flclash" {
            &["FlClashCore.exe", "mihomo.exe"]
        } else {
            &["verge-mihomo.exe", "mihomo.exe"]
        };
        let apps: &[&str] = if id == "flclash" {
            &["FlClash.exe", "flclash.exe"]
        } else {
            &["clash-verge.exe", "Clash Verge.exe"]
        };
        let core = find_file(&probes, cores);
        let app = find_file(installs, apps);
        let result = rows(id, home);
        let error = result.as_ref().err().cloned();
        let profiles: Vec<_> = result.unwrap_or_default().iter().filter_map(|row| {
            let identifier = text(row,if id == "flclash" {"id"} else {"uid"});
            if identifier.is_empty() { return None; }
            let name = sources::public_name(text(row,if id == "flclash" {"label"} else {"name"}));
            Some(json!({"id":identifier,"name":if name.is_empty(){"本地配置".into()}else{name},"kind":if ["url","remote"].contains(&text(row,"type")){"url"}else{"file"}}))
        }).collect();
        output.push(json!({"id":id,"name":name,"config_dir":home,"core_path":core.as_ref().map(|p|p.to_string_lossy()).unwrap_or_default(),"app_path":app.as_ref().map(|p|p.to_string_lossy()).unwrap_or_default(),"installed":core.is_some() || app.is_some(),"profiles_readable":!profiles.is_empty(),"profiles":profiles,"error":error}));
    }
    Ok(json!(output))
}

pub fn discover_clients(config_dirs: &Value) -> Result<Value, String> {
    discover(config_dirs, &install_dirs())
}

pub fn import_profiles(
    workspace: &mut Value,
    selections: &Value,
    clients: &Value,
    cancel: &AtomicBool,
) -> Result<Value, String> {
    let selections = selections.as_array().ok_or("client_selections_invalid")?;
    let available: HashMap<_, _> = clients
        .as_array()
        .ok_or("client_list_invalid")?
        .iter()
        .map(|client| (text(client, "id"), client))
        .collect();
    let operation = Operation::new(cancel);
    let mut candidate = workspace.clone();
    let mut imported = Vec::new();
    let mut errors = Vec::new();
    for selection in selections {
        operation.check()?;
        let client_id = text(selection, "client_id");
        let profile_id = text(selection, "profile_id");
        let result = (|| -> Result<String, String> {
            let client = available.get(client_id).ok_or("client_not_found")?;
            let home = std::fs::canonicalize(text(client, "config_dir"))
                .map_err(|_| "client_config_dir_missing".to_string())?;
            let raw = rows(client_id, &home)?;
            let row = raw
                .iter()
                .find(|row| {
                    text(row, if client_id == "flclash" { "id" } else { "uid" }) == profile_id
                })
                .ok_or("client_profile_not_found")?;
            let import_key = hex::encode(Sha256::digest(
                format!("{client_id}:{}:{profile_id}", home.display()).as_bytes(),
            ));
            if candidate["sources"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|source| text(source, "import_key") == import_key)
            {
                return Err("profile_already_imported".into());
            }
            let filename = if client_id == "flclash" {
                format!("{profile_id}.yaml")
            } else {
                text(row, "file").to_owned()
            };
            if filename.is_empty() {
                return Err("client_profile_path_invalid".into());
            }
            let path = sources::confined_yaml(&home, &format!("profiles/{filename}"))?;
            // Confine symlink/junction resolution to the profile directory as well as the home.
            if home.join("profiles").exists() {
                let profiles = std::fs::canonicalize(home.join("profiles"))
                    .map_err(|_| "client_profile_path_invalid".to_string())?;
                if !path.starts_with(profiles) {
                    return Err("client_profile_path_invalid".into());
                }
            }
            let kind = if ["url", "remote"].contains(&text(row, "type")) {
                "url"
            } else {
                "file"
            };
            let name = sources::public_name(text(
                row,
                if client_id == "flclash" {
                    "label"
                } else {
                    "name"
                },
            ));
            let mut source = json!({"name":if name.is_empty(){"导入配置".into()}else{name},"kind":kind,"enabled":true,"import_key":import_key});
            if kind == "url" {
                source["url"] = row["url"].clone();
            } else {
                source["path"] = json!(path);
            }
            // Each selection is atomic. A failed provider closure does not leave a partial source.
            let mut selection_candidate = candidate.clone();
            let sid = sources::add_source(&mut selection_candidate, source)?;
            if path.is_file() {
                let original = sources::parse_payload(&sources::read_file(&path, &operation)?)?;
                sources::seed_source(
                    &mut selection_candidate,
                    &sid,
                    &original,
                    Some(&home),
                    &operation,
                )?;
            } else if kind == "file" {
                return Err("local_source_missing".into());
            }
            if cancel.load(Ordering::Relaxed) {
                return Err("operation_cancelled".into());
            }
            candidate = selection_candidate;
            Ok(sid)
        })();
        match result {
            Ok(sid) => imported.push(json!({"source_id":sid,"client_id":client_id})),
            Err(error)
                if ["operation_cancelled", "operation_deadline_exceeded"]
                    .contains(&error.as_str()) =>
            {
                return Err(error)
            }
            Err(error) => errors.push(json!({"client_id":client_id,"error":error})),
        }
    }
    operation.check()?;
    let count = imported.len();
    *workspace = candidate;
    Ok(json!({"imported":imported,"errors":errors,"count":count}))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn node_yaml() -> &'static str {
        "proxies:\n  - name: Japan Mock\n    type: ss\n    server: example.invalid\n    port: 443\n    cipher: aes-128-gcm\n    password: fictional-password\n"
    }
    fn setup() -> (tempfile::TempDir, Value) {
        let dir = tempfile::tempdir().unwrap();
        let fl = dir.path().join("fl");
        let verge = dir.path().join("verge");
        std::fs::create_dir_all(fl.join("profiles")).unwrap();
        std::fs::create_dir_all(verge.join("profiles")).unwrap();
        let db = Connection::open(fl.join("database.sqlite")).unwrap();
        db.execute(
            "CREATE TABLE profiles (id INTEGER,type TEXT,label TEXT,url TEXT)",
            [],
        )
        .unwrap();
        db.execute("INSERT INTO profiles VALUES (1,'url','Mock subscription','https://example.invalid/mock-token')",[]).unwrap();
        db.execute(
            "INSERT INTO profiles VALUES (2,'local','https://example.invalid/private-name','')",
            [],
        )
        .unwrap();
        std::fs::write(fl.join("profiles/1.yaml"), node_yaml()).unwrap();
        std::fs::write(fl.join("profiles/2.yaml"), node_yaml()).unwrap();
        std::fs::write(verge.join("profiles.yaml"),"items:\n  - uid: mock-uid\n    type: local\n    name: Mock local\n    file: mock.yaml\n  - uid: script-ignored\n    type: script\n    name: Ignore\n").unwrap();
        std::fs::write(verge.join("profiles/mock.yaml"), node_yaml()).unwrap();
        let clients = discover(&json!({"flclash":fl,"verge":verge}), &[]).unwrap();
        (dir, clients)
    }

    #[test]
    fn discovery_returns_public_metadata_and_keeps_client_bytes() {
        let (_dir, clients) = setup();
        assert_eq!(clients[0]["profiles"].as_array().unwrap().len(), 2);
        assert_eq!(clients[1]["profiles"].as_array().unwrap().len(), 1);
        let output = clients.to_string();
        assert!(!output.contains("mock-token"));
        assert!(!output.contains("private-name"));
        assert!(!output.contains("fictional-password"));
    }

    #[test]
    fn selected_import_seed_and_dedup_are_read_only() {
        let (dir, clients) = setup();
        let db = dir.path().join("fl/database.sqlite");
        let profile = dir.path().join("fl/profiles/1.yaml");
        let before = (
            std::fs::read(&db).unwrap(),
            std::fs::read(&profile).unwrap(),
        );
        let selections = json!([{"client_id":"flclash","profile_id":"1"},{"client_id":"verge","profile_id":"mock-uid"}]);
        let mut w = json!({"sources":[],"records":[],"overrides":{}});
        let cancel = AtomicBool::new(false);
        let report = import_profiles(&mut w, &selections, &clients, &cancel).unwrap();
        assert_eq!(report["count"], 2);
        assert_eq!(w["records"].as_array().unwrap().len(), 2);
        assert_eq!(w["sources"][0]["kind"], "url");
        assert_eq!(w["sources"][0]["status"], "ok");
        let report = import_profiles(&mut w, &selections, &clients, &cancel).unwrap();
        assert_eq!(report["count"], 0);
        assert_eq!(report["errors"][0]["error"], "profile_already_imported");
        assert_eq!(
            (std::fs::read(db).unwrap(), std::fs::read(profile).unwrap()),
            before
        );
    }

    #[test]
    fn cancelled_import_and_traversal_leave_workspace_unchanged() {
        let (_dir, clients) = setup();
        let mut w = json!({"sources":[],"records":[]});
        let before = w.clone();
        let selections = json!([{"client_id":"flclash","profile_id":"1"}]);
        assert_eq!(
            import_profiles(&mut w, &selections, &clients, &AtomicBool::new(true)).unwrap_err(),
            "operation_cancelled"
        );
        assert_eq!(w, before);
        let home = PathBuf::from(text(&clients[1], "config_dir"));
        std::fs::write(
            home.join("profiles.yaml"),
            "items:\n  - uid: bad\n    type: local\n    name: Mock\n    file: ../../escape.yaml\n",
        )
        .unwrap();
        let report = import_profiles(
            &mut w,
            &json!([{"client_id":"verge","profile_id":"bad"}]),
            &clients,
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(report["count"], 0);
        assert_eq!(report["errors"][0]["error"], "client_profile_path_invalid");
        assert_eq!(w, before);
    }
}
