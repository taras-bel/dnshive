//! DnsHive mobile shell: launches the CLI engine and streams its output.

use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, State};

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobConfig {
    pub server: String,
    pub zone: String,
    pub domain: String,
    pub action: String,
    pub rtype: String,
    pub name: String,
    pub value: String,
    pub ttl: u32,
    pub tcp: bool,
    pub tsig_key: String,
    pub tsig_secret: String,
    pub tsig_alg: String,
}

#[derive(Clone, Serialize)]
pub struct LineEvent {
    pub line: String,
    pub kind: String,
}

#[derive(Default)]
pub struct JobState {
    child: Arc<Mutex<Option<Child>>>,
    running: Arc<AtomicBool>,
}

fn engine_path(app: &AppHandle) -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("DNSHIVE_BIN") {
        return Some(std::path::PathBuf::from(p));
    }
    let exe_name = if cfg!(windows) { "dnshive.exe" } else { "dnshive" };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for cand in [dir.join(exe_name), dir.join("resources").join(exe_name)] {
                if cand.exists() {
                    return Some(cand);
                }
            }
        }
    }
    if let Ok(res) = app.path().resource_dir() {
        let cand = res.join(exe_name);
        if cand.exists() {
            return Some(cand);
        }
    }
    None
}

fn build_args(cfg: &JobConfig) -> Vec<String> {
    let mut a: Vec<String> = vec!["dns".into()];
    let mut duzdu = |a: &mut Vec<String>| {
        a.push("duzdu".into());
        a.push(cfg.action.clone());
    };
    match cfg.action.as_str() {
        "find-dcs" => {
            a.push("find-dcs".into());
            a.push("--domain".into());
            a.push(cfg.domain.clone());
            if !cfg.server.is_empty() {
                a.push("--nameserver".into());
                a.push(cfg.server.clone());
            }
        }
        "check" => {
            duzdu(&mut a);
            a.push("--server".into());
            a.push(cfg.server.clone());
            a.push("--zone".into());
            a.push(cfg.zone.clone());
        }
        "get" => {
            duzdu(&mut a);
            push_common(&mut a, cfg);
            a.push("--name".into());
            a.push(cfg.name.clone());
        }
        "add" => {
            duzdu(&mut a);
            push_common(&mut a, cfg);
            a.push("--name".into());
            a.push(cfg.name.clone());
            a.push("--value".into());
            a.push(cfg.value.clone());
            a.push("--ttl".into());
            a.push(cfg.ttl.to_string());
        }
        "delete" => {
            duzdu(&mut a);
            push_common(&mut a, cfg);
            a.push("--name".into());
            a.push(cfg.name.clone());
            if !cfg.value.is_empty() {
                a.push("--value".into());
                a.push(cfg.value.clone());
            }
        }
        "replace" => {
            duzdu(&mut a);
            push_common(&mut a, cfg);
            a.push("--name".into());
            a.push(cfg.name.clone());
            a.push("--value".into());
            a.push(cfg.value.clone());
            a.push("--ttl".into());
            a.push(cfg.ttl.to_string());
        }
        _ => {}
    }
    if cfg.tcp && cfg.action != "find-dcs" && cfg.action != "check" {
        a.push("--tcp".into());
    }
    if cfg.action != "find-dcs" && !cfg.tsig_key.is_empty() && !cfg.tsig_secret.is_empty() {
        a.push("--tsig-key".into());
        a.push(cfg.tsig_key.clone());
        a.push("--tsig-secret".into());
        a.push(cfg.tsig_secret.clone());
        a.push("--tsig-alg".into());
        a.push(cfg.tsig_alg.clone());
    }
    a
}

fn push_common(a: &mut Vec<String>, cfg: &JobConfig) {
    a.push("--server".into());
    a.push(cfg.server.clone());
    a.push("--zone".into());
    a.push(cfg.zone.clone());
    a.push("--type".into());
    a.push(cfg.rtype.clone());
}

fn spawn_engine(app: &AppHandle, cfg: &JobConfig) -> Result<Child, String> {
    let bin = engine_path(app)
        .ok_or_else(|| "DnsHive engine binary not found (set DNSHIVE_BIN or bundle it)".to_string())?;
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Command::new(&bin)
        .args(build_args(cfg))
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start {}: {e}", bin.display()))
}

fn spawn_reader<R: std::io::Read + Send + 'static>(app: AppHandle, stream: R, kind: &'static str) {
    std::thread::spawn(move || {
        let reader = BufReader::new(stream);
        for line in reader.lines().map_while(Result::ok) {
            let _ = app.emit("job-line", LineEvent { line, kind: kind.to_string() });
        }
    });
}

#[tauri::command]
async fn start_job(app: AppHandle, state: State<'_, JobState>, cfg: JobConfig) -> Result<(), String> {
    if state.running.swap(true, Ordering::SeqCst) {
        return Err("a job is already running".to_string());
    }
    let mut child = match spawn_engine(&app, &cfg) {
        Ok(c) => c,
        Err(e) => {
            state.running.store(false, Ordering::SeqCst);
            return Err(e);
        }
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let child_slot = state.child.clone();
    if let Ok(mut slot) = child_slot.lock() {
        *slot = Some(child);
    }
    if let Some(out) = stdout {
        spawn_reader(app.clone(), out, "out");
    }
    if let Some(err) = stderr {
        spawn_reader(app.clone(), err, "err");
    }

    let running = state.running.clone();
    let waiter_slot = state.child.clone();
    let app2 = app.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_millis(200));
        let mut guard = match waiter_slot.lock() {
            Ok(g) => g,
            Err(_) => break,
        };
        match guard.as_mut() {
            Some(c) => match c.try_wait() {
                Ok(Some(status)) => {
                    *guard = None;
                    running.store(false, Ordering::SeqCst);
                    let msg = if status.success() {
                        String::new()
                    } else {
                        format!("exit code {:?}", status.code())
                    };
                    let _ = app2.emit("job-finished", msg);
                    break;
                }
                Ok(None) => {}
                Err(_) => {
                    *guard = None;
                    running.store(false, Ordering::SeqCst);
                    break;
                }
            },
            None => break,
        }
    });
    Ok(())
}

#[tauri::command]
fn stop_job(state: State<'_, JobState>) -> Result<(), String> {
    if let Ok(mut guard) = state.child.lock() {
        if let Some(child) = guard.as_mut() {
            let _ = child.kill();
        }
    }
    Ok(())
}

#[tauri::command]
fn export_log(app: AppHandle, text: String) -> Result<String, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let path = dir.join(format!("dnshive-log-{}.txt", ts));
    std::fs::write(&path, text).map_err(|e| e.to_string())?;
    Ok(path.display().to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let result = tauri::Builder::default()
        .manage(JobState::default())
        .invoke_handler(tauri::generate_handler![start_job, stop_job, export_log])
        .run(tauri::generate_context!());
    if let Err(e) = result {
        eprintln!("dnshive-mobile: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> JobConfig {
        JobConfig {
            server: "10.0.0.10".into(),
            zone: "corp.local".into(),
            domain: "corp.local".into(),
            action: "add".into(),
            rtype: "A".into(),
            name: "ws01".into(),
            value: "10.0.0.66".into(),
            ttl: 60,
            tcp: false,
            tsig_key: String::new(),
            tsig_secret: String::new(),
            tsig_alg: "hmac-sha256".into(),
        }
    }

    #[test]
    fn add_args() {
        assert_eq!(
            build_args(&base()).join(" "),
            "dns duzdu add --server 10.0.0.10 --zone corp.local --type A --name ws01 --value 10.0.0.66 --ttl 60"
        );
    }

    #[test]
    fn find_dcs_and_tsig() {
        let mut cfg = base();
        cfg.action = "find-dcs".into();
        cfg.server = "8.8.8.8".into();
        assert_eq!(
            build_args(&cfg).join(" "),
            "dns find-dcs --domain corp.local --nameserver 8.8.8.8"
        );

        cfg.action = "get".into();
        cfg.tsig_key = "key.corp.local".into();
        cfg.tsig_secret = "c2VjcmV0".into();
        cfg.tcp = true;
        let a = build_args(&cfg).join(" ");
        assert!(a.contains("--tcp"));
        assert!(a.contains("--tsig-key key.corp.local"));
        assert!(a.contains("--tsig-secret c2VjcmV0"));
    }
}
