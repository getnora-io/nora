//! At start the server makes its local store directory, or does not start, naming it (P1); and
//! the environment turns the maintenance schedules off over a config file that turns them on.

use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn health(port: u16) -> bool {
    use std::io::Write;
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    let _ =
        stream.write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    let mut response = String::new();
    stream.read_to_string(&mut response).is_ok() && response.starts_with("HTTP/1.1 ")
}

/// `nora serve` in `dir` with `env`, its output to `log`.
fn spawn(dir: &Path, port: u16, env: &[(&str, &str)], log: &Path) -> Server {
    let out = std::fs::File::create(log).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_nora"));
    command
        .arg("serve")
        .current_dir(dir)
        .env_remove("NORA_CONFIG_PATH")
        .env_remove("NORA_GC_ENABLED")
        .env_remove("NORA_RETENTION_ENABLED")
        .env("NORA_HOST", "127.0.0.1")
        .env("NORA_PORT", port.to_string())
        .stdin(Stdio::null())
        .stdout(out.try_clone().unwrap())
        .stderr(out);
    for (key, value) in env {
        command.env(key, value);
    }
    Server(command.spawn().unwrap())
}

fn wait_up(server: &mut Server, port: u16) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !health(port) {
        assert!(server.0.try_wait().unwrap().is_none(), "nora serve exited");
        assert!(Instant::now() < deadline, "nora serve did not come up");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A store directory that does not exist yet is made at start, parents included.
#[test]
fn the_server_makes_its_store_directory_at_start() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("a/b/store");
    let port = free_port();
    let mut server = spawn(
        dir.path(),
        port,
        &[("NORA_STORAGE_PATH", store.to_str().unwrap())],
        &dir.path().join("log"),
    );
    wait_up(&mut server, port);
    assert!(store.is_dir());
}

/// A store path that cannot be a directory (a file is there) stops the server at start, with
/// the path in its output.
#[test]
fn a_store_path_that_is_a_file_stops_the_server_at_start() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::write(&store, b"not a directory").unwrap();
    let port = free_port();
    let log = dir.path().join("log");
    let mut server = spawn(
        dir.path(),
        port,
        &[("NORA_STORAGE_PATH", store.to_str().unwrap())],
        &log,
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = server.0.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "nora serve kept running");
        assert!(!health(port), "nora serve came up on a file");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!status.success());
    let output = std::fs::read_to_string(&log).unwrap();
    assert!(output.contains(store.to_str().unwrap()), "{output}");
}

/// Both schedules on in the config file, both turned off by the environment: neither pass is
/// registered. The same file without the environment registers both (the control).
#[test]
fn the_environment_turns_both_schedules_off_over_the_config_file() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(
        &config,
        "[gc]\nenabled = true\ninterval = 3600\n\n[retention]\nenabled = true\ninterval = 3600\n\n[[retention.rules]]\nregistry = \"maven\"\nkeep_last = 1\n",
    )
    .unwrap();
    let store = dir.path().join("data");
    let base = [
        ("NORA_CONFIG_PATH", config.to_str().unwrap()),
        ("NORA_STORAGE_PATH", store.to_str().unwrap()),
    ];
    let run = |env: &[(&str, &str)], name: &str| -> String {
        let port = free_port();
        let log = dir.path().join(name);
        let mut server = spawn(dir.path(), port, env, &log);
        wait_up(&mut server, port);
        drop(server);
        std::fs::read_to_string(&log).unwrap()
    };
    let on = run(&base, "on.log");
    assert!(on.contains("GC scheduler started"), "control: {on}");
    assert!(on.contains("Retention scheduler started"), "control: {on}");

    let mut off_env = base.to_vec();
    off_env.push(("NORA_GC_ENABLED", "false"));
    off_env.push(("NORA_RETENTION_ENABLED", "false"));
    let off = run(&off_env, "off.log");
    assert!(!off.contains("GC scheduler started"), "{off}");
    assert!(!off.contains("Retention scheduler started"), "{off}");
}
