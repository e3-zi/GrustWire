use ra_service::{default_socket_path, Engine};
use std::env;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let sim = args.iter().any(|a| a == "--sim");
    let cmd = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .map(String::as_str)
        .unwrap_or("status");

    let db_path = env::var("RA_STORAGE_DB").ok().map(PathBuf::from);
    if !sim {
        let sock = default_socket_path();
        if let Ok(mut stream) = UnixStream::connect(&sock) {
            let _ = writeln!(stream, "{cmd}");
            let mut resp = String::new();
            if BufReader::new(stream).read_line(&mut resp).is_ok() {
                print!("{resp}");
                return;
            }
        }
    }

    let eng = Engine::new(sim, db_path);
    match cmd {
        "status" => println!("{}", eng.state.lock().unwrap().to_status_json()),
        "flows" | "apps" => println!("{}", eng.state.lock().unwrap().to_apps_json()),
        "hosts" => println!("{}", eng.state.lock().unwrap().to_hosts_json()),
        "traffic" => println!("{}", eng.state.lock().unwrap().to_traffic_json()),
        "alerts" => println!("{}", eng.state.lock().unwrap().to_alerts_json(0)),
        "things" => println!("{}", eng.state.lock().unwrap().to_things_json()),
        "firewall" => {
            let g = eng.state.lock().unwrap();
            println!(
                "{{\"mode\":\"{}\",\"privileged\":{},\"status\":\"{}\"}}",
                g.firewall.mode.as_str(),
                g.firewall.privileged,
                g.firewall.status_message
            );
        }
        "watch" => {
            for _ in 0..3 {
                eng.state.lock().unwrap().tick();
                println!("{}", eng.state.lock().unwrap().to_status_json());
                thread::sleep(Duration::from_secs(1));
            }
        }
        other => {
            eprintln!("Unknown command: {other}. Use: status | flows | alerts | things | firewall | watch [--sim]");
            std::process::exit(1);
        }
    }
}
