use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn find_onec_bin() -> Option<PathBuf> {
    let exe_name = if cfg!(windows) { "1cv8.exe" } else { "1cv8" };
    if let Ok(dir) = env::var("ONEC_BIN") {
        let candidate = PathBuf::from(&dir);
        if candidate.is_file() {
            return Some(candidate);
        }
        let with_name = candidate.join(exe_name);
        if with_name.is_file() {
            return Some(with_name);
        }
        panic!("ONEC_BIN is set to '{dir}', but '{exe_name}' was not found there");
    }
    None
}

fn find_crserver_bin(designer: &Path) -> Option<PathBuf> {
    let name = if cfg!(windows) {
        "crserver.exe"
    } else {
        "crserver"
    };
    let candidate = designer.with_file_name(name);
    if candidate.is_file() {
        Some(candidate)
    } else {
        None
    }
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn wait_for_port(addr: SocketAddr, child: &mut Child, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().expect("try_wait") {
            panic!("process exited early with status {status}");
        }
        if TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("process did not open {addr} within {:?}", timeout);
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn run_designer(designer: &Path, cwd: &Path, args: &[&str]) {
    let log = cwd.join("designer.log");
    let _ = fs::remove_file(&log);
    let status = Command::new(designer)
        .args(args)
        .args(["/DisableStartupDialogs", "/DisableStartupMessages", "/Out"])
        .arg(&log)
        .current_dir(cwd)
        .status()
        .expect("spawn 1cv8 designer");
    if !status.success() {
        let msg = fs::read_to_string(&log).unwrap_or_else(|_| format!("{args:?}"));
        panic!("1cv8 failed ({status}): {msg}");
    }
}

fn write_proxy_configs(
    root: &Path,
    proxy_port: u16,
    storage_port: u16,
    temp_dir: &Path,
) -> (PathBuf, PathBuf) {
    let rules_path = root.join("rules.toml");
    fs::write(
        &rules_path,
        r#"[defaults]
stop_dir = "stop-files"
fail_mode = "fail_closed"

[[rules]]
id = "allow-all"
enabled = true
type = "comment_regex"
methods = ["DevDepot_commitObjects"]
aliases = ["*"]
pattern = "(?s).*"
"#,
    )
    .expect("write rules.toml");

    let config_path = root.join("config.toml");
    let config_toml = format!(
        r#"[server]
listen = "127.0.0.1:{proxy_port}"
temp_dir = "{}"

[telemetry]
enabled = false

[validators]
rules_file = "{}"
hot_reload = false

[routing]
unknown_version_policy = "fallback"
fallback_upstream = "127.0.0.1:{storage_port}"
"#,
        temp_dir.display().to_string().replace('\\', "\\\\"),
        rules_path.display().to_string().replace('\\', "\\\\"),
    );
    fs::write(&config_path, config_toml).expect("write config.toml");
    (config_path, rules_path)
}

fn collect_files(root: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    fn walk(base: &Path, dir: &Path, out: &mut std::collections::BTreeMap<PathBuf, Vec<u8>>) {
        for entry in fs::read_dir(dir).expect("read_dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if path.is_dir() {
                walk(base, &path, out);
            } else if path.file_name().and_then(|n| n.to_str()) != Some("ConfigDumpInfo.xml") {
                let rel = path.strip_prefix(base).unwrap().to_path_buf();
                out.insert(rel, fs::read(&path).expect("read exported file"));
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    walk(root, root, &mut out);
    out
}

#[test]
#[ignore = "requires real 1C Configurator & crserver (set ONEC_BIN)"]
fn test_dump_through_proxy() {
    let Some(designer) = find_onec_bin() else {
        eprintln!("ONEC_BIN not set; skipping test_dump_through_proxy");
        return;
    };
    let server = find_crserver_bin(&designer).expect("crserver binary next to 1cv8");

    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let storage = root.join("storage");
    let base = root.join("base");
    let temp_dir = root.join("temp");
    fs::create_dir_all(&storage).unwrap();
    fs::create_dir_all(&temp_dir).unwrap();

    let repo = "test_repo";
    let user = "test_user";

    let create_conn = format!("File={};", base.display());
    run_designer(&designer, root, &["CREATEINFOBASE", &create_conn]);

    let storage_str = storage.join(repo).display().to_string();
    let base_str = base.display().to_string();
    run_designer(
        &designer,
        root,
        &[
            "DESIGNER",
            "/F",
            &base_str,
            "/ConfigurationRepositoryN",
            user,
            "/ConfigurationRepositoryF",
            &storage_str,
            "/ConfigurationRepositoryCreate",
            "-NoBind",
        ],
    );

    let storage_port = free_port();
    let storage_port_str = storage_port.to_string();
    let mut crserver_child = ChildGuard(
        Command::new(&server)
            .args(["-port", &storage_port_str, "-d"])
            .arg(&storage)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn crserver"),
    );
    wait_for_port(
        SocketAddr::from(([127, 0, 0, 1], storage_port)),
        &mut crserver_child.0,
        Duration::from_secs(20),
    );

    let proxy_port = free_port();
    let (config_path, _) = write_proxy_configs(root, proxy_port, storage_port, &temp_dir);
    let oproxy_bin = env!("CARGO_BIN_EXE_oproxy");
    let mut oproxy_child = ChildGuard(
        Command::new(oproxy_bin)
            .args(["run", "--config"])
            .arg(&config_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn oproxy"),
    );
    wait_for_port(
        SocketAddr::from(([127, 0, 0, 1], proxy_port)),
        &mut oproxy_child.0,
        Duration::from_secs(20),
    );

    let mut snapshots = Vec::new();
    for endpoint in [storage_port, proxy_port] {
        let archive = root.join(format!("{endpoint}.cf"));
        let archive_str = archive.display().to_string();
        let repo_url = format!("tcp://127.0.0.1:{endpoint}/{repo}");
        run_designer(
            &designer,
            root,
            &[
                "DESIGNER",
                "/F",
                &base_str,
                "/ConfigurationRepositoryN",
                user,
                "/ConfigurationRepositoryF",
                &repo_url,
                "/ConfigurationRepositoryDumpCfg",
                &archive_str,
                "-v",
                "-1",
            ],
        );
        run_designer(
            &designer,
            root,
            &["DESIGNER", "/F", &base_str, "/LoadCfg", &archive_str],
        );
        let export = root.join(endpoint.to_string());
        fs::create_dir_all(&export).unwrap();
        let export_str = export.display().to_string();
        run_designer(
            &designer,
            root,
            &["DESIGNER", "/F", &base_str, "/DumpConfigToFiles", &export_str],
        );
        snapshots.push(collect_files(&export));
    }

    assert!(snapshots[0].contains_key(Path::new("Configuration.xml")));
    assert_eq!(snapshots[0], snapshots[1]);
}

#[test]
#[ignore = "heavy real 1C test: interrupted >64MiB commits + archive roundtrip (set ONEC_BIN & OPROXY_HEAVY_1C=1)"]
fn test_interrupted_commits_and_archive() {
    if env::var("OPROXY_HEAVY_1C").as_deref() != Ok("1") {
        eprintln!("OPROXY_HEAVY_1C != 1; skipping heavy test_interrupted_commits_and_archive");
        return;
    }
    let Some(designer) = find_onec_bin() else {
        eprintln!("ONEC_BIN not set; skipping test_interrupted_commits_and_archive");
        return;
    };
    let server = find_crserver_bin(&designer).expect("crserver binary next to 1cv8");

    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let storage = root.join("storage");
    let base = root.join("base");
    let temp_dir = root.join("temp");
    let files = root.join("files");
    fs::create_dir_all(&storage).unwrap();
    fs::create_dir_all(&temp_dir).unwrap();
    fs::create_dir_all(&files).unwrap();

    let repo = "heavy_repo";
    let user = "heavy_user";
    let create_conn = format!("File={};", base.display());
    run_designer(&designer, root, &["CREATEINFOBASE", &create_conn]);

    let storage_port = free_port();
    let storage_port_str = storage_port.to_string();
    let mut crserver_child = ChildGuard(
        Command::new(&server)
            .args(["-port", &storage_port_str, "-d"])
            .arg(&storage)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn crserver"),
    );
    wait_for_port(
        SocketAddr::from(([127, 0, 0, 1], storage_port)),
        &mut crserver_child.0,
        Duration::from_secs(20),
    );

    let proxy_port = free_port();
    let (config_path, _) = write_proxy_configs(root, proxy_port, storage_port, &temp_dir);
    let oproxy_bin = env!("CARGO_BIN_EXE_oproxy");
    let mut oproxy_child = ChildGuard(
        Command::new(oproxy_bin)
            .args(["run", "--config"])
            .arg(&config_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn oproxy"),
    );
    wait_for_port(
        SocketAddr::from(([127, 0, 0, 1], proxy_port)),
        &mut oproxy_child.0,
        Duration::from_secs(20),
    );

    let base_str = base.display().to_string();
    let files_str = files.display().to_string();
    run_designer(
        &designer,
        root,
        &["DESIGNER", "/F", &base_str, "/DumpConfigToFiles", &files_str],
    );

    // Inject a 96 MiB BinaryData CommonTemplate into the dumped configuration.
    let cfg_xml_path = files.join("Configuration.xml");
    let cfg_xml = fs::read_to_string(&cfg_xml_path).expect("read Configuration.xml");
    let version = cfg_xml
        .split("version=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .unwrap_or("2.16");
    let updated_cfg = cfg_xml.replace(
        "<ChildObjects>",
        "<ChildObjects><CommonTemplate>Payload</CommonTemplate>",
    );
    fs::write(&cfg_xml_path, updated_cfg).expect("write Configuration.xml");

    let template_dir = files.join("CommonTemplates/Payload/Ext");
    fs::create_dir_all(&template_dir).unwrap();
    fs::write(
        files.join("CommonTemplates/Payload.xml"),
        format!(
            r#"<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" version="{version}"><CommonTemplate uuid="11111111-1111-1111-1111-111111111111"><Properties><Name>Payload</Name><Synonym/><Comment/><TemplateType>BinaryData</TemplateType></Properties></CommonTemplate></MetaDataObject>"#
        ),
    )
    .unwrap();
    let blob_path = template_dir.join("Template.bin");
    fs::write(&blob_path, b"initial").unwrap();
    let _ = fs::remove_file(files.join("ConfigDumpInfo.xml"));
    run_designer(
        &designer,
        root,
        &["DESIGNER", "/F", &base_str, "/LoadConfigFromFiles", &files_str],
    );

    let remote_url = format!("tcp://127.0.0.1:{proxy_port}/{repo}");
    run_designer(
        &designer,
        root,
        &[
            "DESIGNER",
            "/F",
            &base_str,
            "/ConfigurationRepositoryN",
            user,
            "/ConfigurationRepositoryF",
            &remote_url,
            "/ConfigurationRepositoryCreate",
        ],
    );
    run_designer(
        &designer,
        root,
        &[
            "DESIGNER",
            "/F",
            &base_str,
            "/ConfigurationRepositoryN",
            user,
            "/ConfigurationRepositoryF",
            &remote_url,
            "/ConfigurationRepositoryLock",
        ],
    );

    // Write 96 MiB deterministic payload
    let mut payload_file = fs::File::create(&blob_path).unwrap();
    let block = vec![0xA5u8; 1024 * 1024];
    for _ in 0..96 {
        payload_file.write_all(&block).unwrap();
    }
    payload_file.flush().unwrap();
    let _ = fs::remove_file(files.join("ConfigDumpInfo.xml"));
    run_designer(
        &designer,
        root,
        &[
            "DESIGNER",
            "/F",
            &base_str,
            "/ConfigurationRepositoryN",
            user,
            "/ConfigurationRepositoryF",
            &remote_url,
            "/LoadConfigFromFiles",
            &files_str,
            "-files",
            "CommonTemplates/Payload.xml,CommonTemplates/Payload/Ext/Template.bin",
            "-Format",
            "Hierarchical",
            "-partial",
        ],
    );
    run_designer(
        &designer,
        root,
        &[
            "DESIGNER",
            "/F",
            &base_str,
            "/ConfigurationRepositoryN",
            user,
            "/ConfigurationRepositoryF",
            &remote_url,
            "/UpdateDBCfg",
        ],
    );

    // Interrupt commit mid-spool and verify spool cleanup
    for threshold_mb in [68u64, 96u64] {
        let mut child = Command::new(&designer)
            .args([
                "DESIGNER",
                "/F",
                &base_str,
                "/ConfigurationRepositoryN",
                user,
                "/ConfigurationRepositoryF",
                &remote_url,
                "/ConfigurationRepositoryCommit",
                "-comment",
                "interrupted",
                "/DisableStartupDialogs",
                "/DisableStartupMessages",
            ])
            .current_dir(root)
            .spawn()
            .expect("spawn commit");
        let deadline = Instant::now() + Duration::from_secs(180);
        let mut reached = false;
        while Instant::now() < deadline {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            if let Ok(entries) = fs::read_dir(&temp_dir) {
                if entries
                    .flatten()
                    .filter_map(|e| e.metadata().ok())
                    .any(|m| m.len() >= threshold_mb * 1024 * 1024)
                {
                    reached = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = child.kill();
        let _ = child.wait();
        assert!(reached, "commit did not reach {threshold_mb} MiB in spool");

        let cleanup_deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let remaining = fs::read_dir(&temp_dir).unwrap().count();
            if remaining == 0 {
                break;
            }
            assert!(
                Instant::now() < cleanup_deadline,
                "temp spool files were not cleaned up"
            );
            thread::sleep(Duration::from_millis(100));
        }
    }

    // Final full commit + dump + verify
    run_designer(
        &designer,
        root,
        &[
            "DESIGNER",
            "/F",
            &base_str,
            "/ConfigurationRepositoryN",
            user,
            "/ConfigurationRepositoryF",
            &remote_url,
            "/ConfigurationRepositoryCommit",
            "-comment",
            "roundtrip",
        ],
    );
    let archive = root.join("received.cf");
    let archive_str = archive.display().to_string();
    run_designer(
        &designer,
        root,
        &[
            "DESIGNER",
            "/F",
            &base_str,
            "/ConfigurationRepositoryN",
            user,
            "/ConfigurationRepositoryF",
            &remote_url,
            "/ConfigurationRepositoryDumpCfg",
            &archive_str,
            "-v",
            "-1",
        ],
    );

    let verify = root.join("verify");
    let verify_conn = format!("File={};", verify.display());
    run_designer(&designer, root, &["CREATEINFOBASE", &verify_conn]);
    let verify_str = verify.display().to_string();
    run_designer(
        &designer,
        root,
        &["DESIGNER", "/F", &verify_str, "/LoadCfg", &archive_str],
    );
    let export = root.join("received");
    fs::create_dir_all(&export).unwrap();
    let export_str = export.display().to_string();
    run_designer(
        &designer,
        root,
        &["DESIGNER", "/F", &verify_str, "/DumpConfigToFiles", &export_str],
    );
    let mut received_blob = Vec::new();
    fs::File::open(export.join("CommonTemplates/Payload/Ext/Template.bin"))
        .unwrap()
        .read_to_end(&mut received_blob)
        .unwrap();
    assert_eq!(received_blob.len(), 96 * 1024 * 1024);
    assert!(received_blob.iter().all(|&b| b == 0xA5));
}
