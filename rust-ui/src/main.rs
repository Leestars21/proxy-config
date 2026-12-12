#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod acceptance;
mod adapters;
mod compiler;
mod discovery;
mod identity;
mod jobs;
mod model;
mod native;
mod probe;
mod sources;
mod storage;
mod ui;

fn default_root() -> std::path::PathBuf {
    let executable =
        std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("ProxyConfigRust.exe"));
    let directory = executable.parent().unwrap_or(std::path::Path::new("."));
    for parent in directory.ancestors().take(6) {
        if parent.join("AGENTS.md").is_file() && parent.join("proxy_config").is_dir() {
            return parent.join("data").join("proxy-config-rust");
        }
    }
    directory.join("data").join("proxy-config-rust")
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let value = |key: &str| {
        args.iter()
            .position(|arg| arg == key)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let root = value("--data-dir")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(default_root);
    if args.iter().any(|arg| {
        arg == "--verify"
            || arg == "--benchmark"
            || arg == "--verify-workspace"
            || arg == "--export-workspace"
    }) {
        let report = if args.iter().any(|arg| arg == "--benchmark") {
            acceptance::benchmark()
        } else if args.iter().any(|arg| arg == "--export-workspace") {
            acceptance::export_local(
                &root,
                value("--target").as_deref(),
                value("--core-path").as_deref().map(std::path::Path::new),
            )?
        } else if args.iter().any(|arg| arg == "--verify-workspace") {
            acceptance::run_local(
                &root,
                value("--target").as_deref(),
                value("--core-path").as_deref().map(std::path::Path::new),
            )?
        } else {
            acceptance::run(
                &root,
                &value("--target").unwrap_or("verge".into()),
                value("--core-path").as_deref().map(std::path::Path::new),
            )?
        };
        std::fs::create_dir_all(&root).map_err(|_| "report_directory_failed")?;
        let path = root.join(if args.iter().any(|arg| arg == "--benchmark") {
            "benchmark.json"
        } else if args.iter().any(|arg| arg == "--export-workspace") {
            "export-workspace.json"
        } else if args.iter().any(|arg| arg == "--verify-workspace") {
            "acceptance-workspace.json"
        } else {
            "acceptance.json"
        });
        std::fs::write(
            path,
            serde_json::to_vec_pretty(&report).map_err(|_| "report_encode_failed")?,
        )
        .map_err(|_| "report_write_failed")?;
        println!(
            "{}",
            serde_json::to_string(&report).map_err(|_| "report_encode_failed")?
        );
        if report["pass"] == false {
            return Err("acceptance_failed".into());
        }
        return Ok(());
    }
    let demo = args.iter().any(|arg| arg == "--demo");
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([1100.0, 680.0])
            .with_min_inner_size([900.0, 560.0]),
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };
    eframe::run_native(
        if demo {
            "Proxy Config Rust · 虚构演示"
        } else {
            "Proxy Config Rust"
        },
        options,
        Box::new(move |cc| Ok(Box::new(ui::ProxyApp::new(cc, root, demo)))),
    )
    .map_err(|_| "desktop_start_failed".into())
}

fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("internal_error")));
    if let Err(code) = run() {
        eprintln!("{code}");
        std::process::exit(1);
    }
}
