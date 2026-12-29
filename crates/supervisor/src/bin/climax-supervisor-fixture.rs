//! Task-owned disposable workload used only by the M05 local development gate.
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    time::Duration,
};
fn main() {
    let args: Vec<_> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--climax-m10-report") {
        println!(
            "{}",
            climax_linux::report().expect("Linux inventory unavailable")
        );
        return;
    }
    if args.get(1).map(String::as_str) != Some("--climax-m05-fixture")
        || rustix::process::geteuid().is_root()
        || std::fs::read("TASK-OWNED-M05").ok().as_deref()
            != Some(b"Climax M05 disposable process tests only\n")
    {
        std::process::exit(2);
    }
    match args.get(2).map(String::as_str).unwrap_or("echo") {
        "echo" => {
            let mut input = Vec::new();
            std::io::stdin()
                .take(131073)
                .read_to_end(&mut input)
                .unwrap();
            let mut fds: Vec<_> = std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .map(|f| f.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            fds.sort();
            println!(
                "{}",
                serde_json::json!({"argv":args,"environment":std::env::vars().collect::<std::collections::BTreeMap<_,_>>(),"stdin":climax_contracts::canonical::hex(&input),"fds":fds,"uid":rustix::process::geteuid().as_raw(),"cwd":std::env::current_dir().unwrap(),"no_new_privs":std::fs::read_to_string("/proc/self/status").unwrap().lines().find(|s|s.starts_with("NoNewPrivs:")).unwrap()})
            );
            eprintln!("fixture-stderr");
        }
        "linux-observe" => {
            let proc = std::fs::read_to_string("/proc/self/status").unwrap();
            let limits = [
                rustix::process::Resource::Cpu,
                rustix::process::Resource::As,
                rustix::process::Resource::Nofile,
                rustix::process::Resource::Nproc,
                rustix::process::Resource::Fsize,
                rustix::process::Resource::Core,
            ]
            .map(|r| {
                let l = rustix::process::getrlimit(r);
                serde_json::json!({"soft":l.current,"hard":l.maximum})
            });
            println!(
                "{}",
                serde_json::json!({"inventory":climax_linux::measure().unwrap(),"cwd":std::env::current_dir().unwrap(),"no_new_privs":proc.lines().find(|l|l.starts_with("NoNewPrivs:")).unwrap(),"limits":limits})
            );
        }
        "linux-nofile" => {
            let mut files = Vec::new();
            loop {
                match std::fs::File::open("TASK-OWNED-M05") {
                    Ok(f) => {
                        files.push(f);
                        assert!(files.len() <= 256);
                    }
                    Err(e) => {
                        assert_eq!(e.raw_os_error(), Some(libc::EMFILE));
                        println!("{}", files.len());
                        break;
                    }
                }
            }
        }
        "linux-memory" => {
            let mut bytes: Vec<u8> = Vec::new();
            assert!(bytes.try_reserve_exact(536870912).is_err());
            println!("address-space-limit-observed");
        }
        "linux-file-limit" => {
            let mut file = std::fs::File::create("limited-output").unwrap();
            for _ in 0..8 {
                file.write_all(&[0u8; 1024]).unwrap();
            }
            panic!("file limit was not enforced");
        }
        "linux-cpu-limit" => {
            let end = std::time::Instant::now() + Duration::from_secs(3);
            while std::time::Instant::now() < end {
                std::hint::black_box(1 + 1);
            }
            panic!("CPU limit was not enforced");
        }
        "linux-host-dac" => {
            // The caller provides only a task-owned marked sibling fixture. This
            // positively demonstrates that host-user does NOT isolate files.
            let outside = std::path::Path::new(&args[3]);
            assert_eq!(
                std::fs::read(outside.join("TASK-OWNED-M10")).unwrap(),
                b"M10 DAC fixture\n"
            );
            std::fs::write(outside.join("observed"), b"host DAC permits this\n").unwrap();
            println!("host-dac-access-observed");
        }
        "script" => {
            let raw = std::fs::read(&args[3]).unwrap();
            println!(
                "{}",
                serde_json::json!({"argv":args,"script":climax_contracts::canonical::hex(&raw)})
            );
        }
        "count" => {
            use std::fs::OpenOptions;
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open("starts")
                .unwrap();
            writeln!(file, "start").unwrap();
            file.sync_all().unwrap();
            std::thread::sleep(Duration::from_millis(
                args.get(3)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(200)
                    .min(10000),
            ));
        }
        "exit" => std::process::exit(args.get(3).and_then(|s| s.parse().ok()).unwrap_or(0)),
        "sleep" => {
            println!("ready");
            std::thread::sleep(Duration::from_millis(
                args.get(3)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(10000)
                    .min(10000),
            ));
        }
        "flood" | "flood-pause" | "linux-flood-gated" => {
            let count: usize = args
                .get(3)
                .and_then(|s| s.parse().ok())
                .unwrap_or(1000000)
                .min(16000000);
            let stderr = std::thread::spawn(move || {
                let mut o = std::io::stderr();
                for _ in 0..count.div_ceil(1024) {
                    if o.write_all(&[b'e'; 1024]).is_err() {
                        break;
                    }
                }
            });
            let mut o = std::io::stdout();
            for _ in 0..count.div_ceil(1024) {
                if o.write_all(&[b'o'; 1024]).is_err() {
                    break;
                }
            }
            stderr.join().unwrap();
            if args[2] == "flood-pause" {
                std::thread::sleep(Duration::from_millis(1000));
            }
            if args[2] == "linux-flood-gated" {
                // Keep the observed truncated receipt nonterminal until the
                // task driver acknowledges it. No fixed sleep race; still bounded.
                let release = &args[4];
                assert!(release.starts_with("M10-output-release-") && !release.contains('/'));
                let deadline = std::time::Instant::now() + Duration::from_secs(8);
                while !std::path::Path::new(release).exists() {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "fixture acknowledgement timeout"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
                assert_eq!(std::fs::read(release).unwrap(), b"observed\n");
            }
        }
        "tree" | "escape" | "orphan" => {
            let mut c = Command::new("/proc/self/exe");
            c.args([
                "--climax-m05-fixture",
                if args[2] == "escape" {
                    "setsid-sleep"
                } else {
                    "sleep"
                },
                "10000",
            ])
            .stdin(Stdio::null());
            // The orphan case deliberately exits so the supervisor must adopt and reap.
            #[allow(clippy::zombie_processes)]
            let mut child = c.spawn().unwrap();
            println!("descendant:{}", child.id());
            if args[2] == "orphan" {
                return;
            }
            std::thread::sleep(Duration::from_secs(10));
            let _ = child.wait();
        }
        "setsid-sleep" => {
            rustix::process::setsid().unwrap();
            println!("new-session:{}", std::process::id());
            std::thread::sleep(Duration::from_secs(10));
        }
        "ignore-term" => {
            ignore_term();
            println!("ignoring-term");
            std::thread::sleep(Duration::from_secs(10));
        }
        "signal" => {
            let _ = rustix::process::kill_process(
                rustix::process::getpid(),
                rustix::process::Signal::TERM,
            );
        }
        _ => std::process::exit(2),
    }
}

// Synthetic child only: force bounded TERM-to-KILL escalation under test.
#[allow(unsafe_code)]
fn ignore_term() {
    // SAFETY: SIG_IGN is the OS-defined constant disposition; no Rust handler executes.
    unsafe {
        libc::signal(libc::SIGTERM, libc::SIG_IGN);
    }
}
