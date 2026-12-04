//! `splinter`: command line interface, Windows service and GUI in one exe.

#[cfg(windows)]
mod autostart;
mod config;
mod doh;
#[cfg(windows)]
mod elevate;
mod find;
#[cfg(windows)]
mod gui;
#[cfg(windows)]
mod i18n;
mod netwatch;
mod runtime;
#[cfg(windows)]
mod service;
mod settings;

use anyhow::{bail, Context, Result};
use clap::{ArgAction, Args, Parser, Subcommand};
use splinter_core::filter;
use splinter_core::probe::ProbeConfig;
use splinter_core::strategy::{Fooling, SplitPos, PRESETS};
use splinter_core::Strategy;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "splinter",
    version,
    about = "Splinter: open-source DPI circumvention for Windows",
    long_about = "Splinter: open-source DPI circumvention for Windows.\n\n\
                  Start it without arguments to open the app. Commands below are for advanced use.\n\
                  Needs Administrator rights and WinDivert.dll + WinDivert64.sys next to splinter.exe."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    /// More logging (-v shows every handled site, -vv everything).
    #[arg(short, long, action = ArgAction::Count, global = true)]
    verbose: u8,
}

#[derive(Subcommand)]
enum Command {
    /// Run in this console until Ctrl+C.
    Run(RunArgs),
    /// Check which sites open right now (no admin needed).
    Test(TestArgs),
    /// Try strategies and save the best one to splinter.toml.
    Find(FindArgs),
    /// Install Splinter as a Windows service and start it.
    Install {
        /// Do not start with Windows.
        #[arg(long)]
        #[cfg_attr(not(windows), allow(dead_code))]
        no_autostart: bool,
    },
    /// Stop and remove the Windows service.
    Uninstall,
    /// Start the installed service.
    Start,
    /// Stop the installed service.
    Stop,
    /// List built-in presets.
    Presets,
    /// Open the app (same as starting without arguments).
    Gui(GuiArgs),
    /// List the networks Splinter has saved settings for.
    Networks {
        /// Forget all saved networks (Splinter searches again on each one).
        #[arg(long)]
        forget: bool,
    },
    /// Internal: entry point used by the Windows service.
    #[command(hide = true)]
    ServiceRun,
}

#[derive(Args, Default)]
struct GuiArgs {
    /// Start hidden in the tray (used when starting with Windows).
    #[arg(long)]
    tray: bool,
}

#[derive(Args, Default)]
struct RunArgs {
    /// Preset to start from (default: splinter.toml if present, else turkey).
    #[arg(short, long)]
    preset: Option<String>,

    /// Split the first TLS/HTTP segment after N bytes (0 disables splitting).
    #[arg(long, value_name = "N")]
    split: Option<usize>,

    /// Split inside the TLS server name instead of at a fixed offset.
    #[arg(long)]
    split_sni: bool,

    /// Split at several positions (multisplit), e.g. `1,midsld` or `host,midhost+1`.
    /// Positions: a number, host, midhost, endhost, sld, midsld, each with optional +N/-N.
    #[arg(long, value_name = "LIST", value_delimiter = ',')]
    split_pos: Vec<SplitPos>,

    /// Split the TLS ClientHello record into several TLS records (tlsrec),
    /// e.g. `midsld` or `1,midsld`. Numbers count from the start of the
    /// record body; markers as in --split-pos. Works alone or with the
    /// other tricks.
    #[arg(long, value_name = "LIST", value_delimiter = ',')]
    tlsrec: Vec<SplitPos>,

    /// Send split parts in normal order instead of reversed.
    #[arg(long)]
    no_reverse: bool,

    /// Decoy TTL = hops to the server minus DELTA (learned per server).
    #[arg(long, value_name = "DELTA")]
    auto_ttl: Option<u8>,

    /// Extra decoy fooling: badseq, badsum, noack (comma separated).
    #[arg(long, value_name = "LIST", value_delimiter = ',')]
    fooling: Vec<Fooling>,

    /// Send every decoy N times.
    #[arg(long, value_name = "N")]
    fake_repeats: Option<u8>,

    /// Send a decoy of the same size before every split part (fakedsplit).
    #[arg(long)]
    fake_split: bool,

    /// HTTP: write the header as `hoSt:`.
    #[arg(long)]
    host_case: bool,

    /// HTTP: mix the case of the host name.
    #[arg(long)]
    host_mix: bool,

    /// Send a decoy request with this TTL before the real one.
    #[arg(long, value_name = "TTL", conflicts_with = "no_fake")]
    fake_ttl: Option<u8>,

    /// Do not send decoy packets.
    #[arg(long)]
    no_fake: bool,

    /// Host name used inside decoy requests.
    #[arg(long, value_name = "HOST")]
    fake_host: Option<String>,

    /// Redirect IPv4 DNS (UDP 53) to this resolver.
    #[arg(long, value_name = "IP")]
    dns_addr: Option<Ipv4Addr>,

    /// Port of the IPv4 DNS resolver.
    #[arg(long, value_name = "PORT")]
    dns_port: Option<u16>,

    /// Redirect IPv6 DNS (UDP 53) to this resolver.
    #[arg(long, value_name = "IP")]
    dnsv6_addr: Option<Ipv6Addr>,

    /// Port of the IPv6 DNS resolver.
    #[arg(long, value_name = "PORT")]
    dnsv6_port: Option<u16>,

    /// Disable DNS handling (both DoH and redirection).
    #[arg(long, conflicts_with_all = ["dns_addr", "dns_port", "dnsv6_addr", "dnsv6_port", "doh"])]
    no_dns: bool,

    /// DNS-over-HTTPS resolver URL (repeat for more). Replaces the default list.
    #[arg(long, value_name = "URL")]
    doh: Vec<String>,

    /// Use plain DNS redirection instead of DNS-over-HTTPS.
    #[arg(long)]
    no_doh: bool,

    /// Drop QUIC/HTTP3 so browsers fall back to TCP.
    #[arg(long)]
    block_quic: bool,

    /// Do not send decoys for QUIC and Discord voice (UDP).
    #[arg(long)]
    no_udp_fake: bool,

    /// Print the WinDivert filter and exit.
    #[arg(long)]
    print_filter: bool,
}

#[derive(Args)]
struct TestArgs {
    /// Sites to test (default: a built-in list of commonly blocked sites).
    sites: Vec<String>,
    /// Seconds to wait for each site.
    #[arg(long, default_value_t = 5)]
    timeout: u64,
    /// Test over IPv6 (AAAA records) instead of IPv4.
    #[arg(short = '6', long)]
    ipv6: bool,
}

#[derive(Args)]
struct FindArgs {
    /// Sites to unblock (default: the built-in test list).
    sites: Vec<String>,
    /// Only print the result, do not write splinter.toml.
    #[arg(long)]
    no_save: bool,
}

fn build_strategy(a: &RunArgs) -> Result<Strategy> {
    let mut s = match &a.preset {
        Some(name) => match Strategy::preset(name) {
            Some(s) => s,
            None => {
                let names: Vec<_> = PRESETS.iter().map(|p| p.name).collect();
                bail!("unknown preset `{name}` (available: {})", names.join(", "));
            }
        },
        None => config::load()?.unwrap_or_else(|| Strategy::preset("turkey").expect("preset")),
    };
    if let Some(n) = a.split {
        s.split_at = n;
    }
    if a.split_sni {
        s.split_at_sni = true;
    }
    if !a.split_pos.is_empty() {
        s.split_pos = a.split_pos.clone();
    }
    if !a.tlsrec.is_empty() {
        s.tlsrec_pos = a.tlsrec.clone();
    }
    if a.no_reverse {
        s.reverse = false;
    }
    if a.auto_ttl.is_some() {
        s.auto_ttl = a.auto_ttl;
    }
    if !a.fooling.is_empty() {
        s.fooling = a.fooling.clone();
    }
    if let Some(n) = a.fake_repeats {
        s.fake_repeats = n;
    }
    if a.fake_split {
        s.fake_split = true;
    }
    if a.host_case {
        s.host_case = true;
    }
    if a.host_mix {
        s.host_mix = true;
    }
    if let Some(ttl) = a.fake_ttl {
        s.fake_ttl = Some(ttl);
    }
    if a.no_fake {
        s.fake_ttl = None;
        s.auto_ttl = None;
        s.fooling.clear();
        s.fake_split = false;
    }
    if let Some(h) = &a.fake_host {
        s.fake_host = h.clone();
    }
    if a.no_dns {
        s.dns = Default::default();
        s.doh.clear();
    }
    if !a.doh.is_empty() {
        s.doh = a.doh.clone();
    }
    if a.no_doh {
        s.doh.clear();
    }
    if a.dns_addr.is_some() || a.dns_port.is_some() {
        let ip = a
            .dns_addr
            .or(s.dns.v4.map(|v| *v.ip()))
            .context("--dns-port needs --dns-addr")?;
        let port = a.dns_port.or(s.dns.v4.map(|v| v.port())).unwrap_or(53);
        s.dns.v4 = Some(SocketAddrV4::new(ip, port));
    }
    if a.dnsv6_addr.is_some() || a.dnsv6_port.is_some() {
        let ip = a
            .dnsv6_addr
            .or(s.dns.v6.map(|v| *v.ip()))
            .context("--dnsv6-port needs --dnsv6-addr")?;
        let port = a.dnsv6_port.or(s.dns.v6.map(|v| v.port())).unwrap_or(53);
        s.dns.v6 = Some(SocketAddrV6::new(ip, port, 0, 0));
    }
    if a.block_quic {
        s.block_quic = true;
    }
    if a.no_udp_fake {
        s.udp_fake = false;
    }
    Ok(s)
}

pub fn describe(s: &Strategy) -> String {
    let on_off = |b: bool| if b { "on" } else { "off" };
    let d = s.desync();
    let split = if !d.split_pos.is_empty() {
        d.split_pos
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",")
    } else if d.split_at_sni {
        "inside SNI".to_string()
    } else {
        d.split_at.to_string()
    };
    let mut decoy = match (d.auto_ttl, d.fake_ttl) {
        (Some(delta), Some(t)) => format!("auto ttl -{delta} (else {t})"),
        (Some(delta), None) => format!("auto ttl -{delta}"),
        (None, Some(t)) => format!("ttl {t}"),
        (None, None) if !d.fooling.is_empty() => "on".to_string(),
        (None, None) => "off".to_string(),
    };
    if !d.fooling.is_empty() {
        let f: Vec<String> = d.fooling.iter().map(|f| f.to_string()).collect();
        decoy.push_str(&format!(" +{}", f.join("+")));
    }
    if d.fake_repeats > 1 {
        decoy.push_str(&format!(" x{}", d.fake_repeats));
    }
    if d.fake_split {
        decoy.push_str(" per-part");
    }
    let chain = if s.chain.is_empty() {
        String::new()
    } else {
        format!(" chain={} rule(s)", s.chain.len())
    };
    let tlsrec = if d.tlsrec_pos.is_empty() {
        "off".to_string()
    } else {
        d.tlsrec_pos
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        "split={split} tlsrec={tlsrec} reverse={} decoy={decoy} udp-decoy={} quic-block={} dns={}{}{chain}",
        on_off(d.reverse),
        on_off(s.udp_fake_enabled()),
        on_off(s.block_quic),
        if s.doh.is_empty() {
            "plain "
        } else {
            "DoH, fallback "
        },
        s.dns.v4.map_or("off".into(), |a| a.to_string()),
    )
}

#[cfg(windows)]
fn warn_conflicts() {
    if service::goodbyedpi_running() {
        log::warn!("The GoodbyeDPI service is running. Stop it first: sc stop GoodbyeDPI");
    }
    if service::state() == service::State::Running {
        log::warn!("The Splinter service is already running. Stop it first: splinter stop");
    }
}

#[cfg(not(windows))]
fn warn_conflicts() {}

fn cmd_run(args: RunArgs) -> Result<()> {
    let strategy = build_strategy(&args)?;
    if args.print_filter {
        println!(
            "{}",
            filter::main_filter(&strategy).context("nothing enabled")?
        );
        if strategy.block_quic {
            println!("{}", filter::quic_filter());
        }
        return Ok(());
    }
    log::info!(
        "Splinter {} starting: {}",
        env!("CARGO_PKG_VERSION"),
        describe(&strategy)
    );
    warn_conflicts();
    let runner = runtime::Runner::start(strategy)?;
    let stopper = runner.stopper();
    ctrlc::set_handler(move || stopper.stop()).context("could not install Ctrl+C handler")?;
    log::info!("Running. Press Ctrl+C to stop.");
    let st = runner.wait();
    log::info!(
        "Stopped. TLS: {}, HTTP: {}, QUIC: {}, Discord voice: {}, DNS redirected: {}, DNS via DoH: {}, chain rule matches: {}, auto TTL decoys: {}, TLS records split: {}",
        st.tls_handled,
        st.http_handled,
        st.quic_handled,
        st.discord_voice_handled,
        st.dns_redirected,
        st.dns_doh,
        st.chain_matched,
        st.auto_ttl_used,
        st.tlsrec_handled
    );
    Ok(())
}

fn cmd_test(args: TestArgs) -> Result<()> {
    let sites = if args.sites.is_empty() {
        find::default_sites()
    } else {
        args.sites
    };
    let cfg = ProbeConfig {
        timeout: std::time::Duration::from_secs(args.timeout),
        ipv6: args.ipv6,
        ..Default::default()
    };
    if args.ipv6 && !splinter_core::probe::has_ipv6() {
        println!("This computer has no IPv6 internet route; IPv6 tests will fail.\n");
    }
    println!(
        "Testing {} sites over {} (DNS via a clean resolver, TLS handshake on port 443)...\n",
        sites.len(),
        if args.ipv6 { "IPv6" } else { "IPv4" }
    );
    let (controls, results) = find::test_sites(&sites, &cfg);
    find::print_results(&controls, &results);
    Ok(())
}

fn cmd_find(args: FindArgs) -> Result<()> {
    warn_conflicts();
    let sites = if args.sites.is_empty() {
        find::default_sites()
    } else {
        args.sites
    };
    let base = config::load_or_default();
    let report = find::find(&base, &sites, &mut |p| match p {
        find::Progress::Resolving => println!("Resolving sites..."),
        find::Progress::Baseline => println!("Testing without Splinter..."),
        find::Progress::Blocked([]) => println!("Nothing in the list is blocked."),
        find::Progress::Blocked(b) => println!("Blocked: {}", b.join(", ")),
        find::Progress::Trying { index, total, name } => {
            print!("[{}/{total}] {name:<45} ", index + 1)
        }
        find::Progress::Tried { ok, total, .. } => println!("{ok}/{total} open"),
    })?;
    match report.best {
        None if report.blocked.is_empty() => println!("\nKeeping the default settings."),
        None => println!("\nNo strategy opened the blocked sites. Your ISP may block by IP; a VPN is needed for those."),
        Some((cand, ok)) => {
            println!("\nBest: {} ({ok}/{} open)\n  {}", cand.name, report.blocked.len(), describe(&cand.strategy));
            if !args.no_save {
                let note = format!("Found by `splinter find`: {}", cand.name);
                let p = config::save(&cand.strategy, &note)?;
                println!("Saved to {}", p.display());
                if let Some(net) = netwatch::current() {
                    settings::save_profile(&net, &cand.strategy, &note)?;
                    println!("Remembered for this network ({}).", net.label);
                }
                #[cfg(windows)]
                if service::state() == service::State::Running {
                    service::stop()?;
                    service::start()?;
                    println!("Restarted the Splinter service with the new settings.");
                }
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn cmd_service(cmd: &Command) -> Result<()> {
    match cmd {
        Command::Install { no_autostart } => {
            service::install(!no_autostart)?;
            service::start()?;
            println!(
                "Splinter service installed and running{}.",
                if *no_autostart {
                    ""
                } else {
                    ", it will start with Windows"
                }
            );
        }
        Command::Uninstall => {
            service::uninstall()?;
            println!("Splinter service and sign-in task removed.");
        }
        Command::Start => {
            service::start()?;
            println!("Splinter service started.");
        }
        Command::Stop => {
            service::stop()?;
            println!("Splinter service stopped.");
        }
        _ => unreachable!(),
    }
    Ok(())
}

#[cfg(not(windows))]
fn cmd_service(_cmd: &Command) -> Result<()> {
    bail!("the Windows service is only available on Windows")
}

/// `splinter.log` above this size is moved to `splinter.log.old` at start.
const LOG_MAX_BYTES: u64 = 2 * 1024 * 1024;

/// Keeps the log from growing forever: if it is bigger than `max`, it
/// replaces the previous `.old` copy and a fresh log is started.
fn rotate_log(path: &std::path::Path, max: u64) {
    if std::fs::metadata(path).is_ok_and(|m| m.len() > max) {
        let old = path.with_extension("log.old");
        let _ = std::fs::remove_file(&old);
        let _ = std::fs::rename(path, &old);
    }
}

fn init_logging(verbose: u8, to_file: bool) {
    let level = match verbose {
        0 => log::LevelFilter::Info,
        1 => log::LevelFilter::Debug,
        _ => log::LevelFilter::Trace,
    };
    let mut b = env_logger::Builder::new();
    b.filter_level(level)
        .format_target(false)
        .format_timestamp_secs();
    if to_file {
        let path = config::exe_dir().join("splinter.log");
        rotate_log(&path, LOG_MAX_BYTES);
        if let Ok(f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            b.target(env_logger::Target::Pipe(Box::new(f)));
        }
    }
    b.init();
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let to_file = matches!(cli.command, Some(Command::ServiceRun));
    init_logging(cli.verbose, to_file);

    let result = match cli.command {
        None => open_gui(false),
        Some(Command::Gui(args)) => open_gui(args.tray),
        Some(Command::Networks { forget }) => cmd_networks(forget),
        Some(Command::Run(args)) => cmd_run(args),
        Some(Command::Test(args)) => cmd_test(args),
        Some(Command::Find(args)) => cmd_find(args),
        Some(Command::Presets) => {
            for p in PRESETS {
                println!("{:<15} {}", p.name, p.summary);
            }
            Ok(())
        }
        Some(Command::ServiceRun) => service_run(),
        Some(cmd) => cmd_service(&cmd),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log::error!("{e:#}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_networks(forget: bool) -> Result<()> {
    if forget {
        let n = settings::forget_profiles()?;
        println!("Forgot {n} saved network(s).");
        return Ok(());
    }
    let profiles = settings::load_profiles();
    let here = netwatch::current();
    if profiles.networks.is_empty() {
        println!("No saved networks yet.");
    }
    for (key, p) in &profiles.networks {
        let mark = if here.as_ref().is_some_and(|n| &n.key == key) {
            "*"
        } else {
            " "
        };
        let name = if p.label.is_empty() { key } else { &p.label };
        println!(
            "{mark} {name}\n    {}\n    {}",
            describe(&p.strategy),
            p.note
        );
    }
    match here {
        Some(n) => println!("\nCurrent network: {} ({})", n.label, n.key),
        None => println!("\nNo network connection right now."),
    }
    Ok(())
}

#[cfg(windows)]
fn open_gui(tray: bool) -> Result<()> {
    gui::run(tray)
}

#[cfg(not(windows))]
fn open_gui(_tray: bool) -> Result<()> {
    use clap::CommandFactory;
    Cli::command().print_help()?;
    Ok(())
}

#[cfg(windows)]
fn service_run() -> Result<()> {
    service::run_dispatcher()
}

#[cfg(not(windows))]
fn service_run() -> Result<()> {
    bail!("the Windows service is only available on Windows")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(extra: &[&str]) -> RunArgs {
        let mut v = vec!["splinter", "run"];
        v.extend_from_slice(extra);
        match Cli::parse_from(v).command {
            Some(Command::Run(a)) => a,
            _ => unreachable!(),
        }
    }

    #[test]
    fn explicit_preset() {
        assert_eq!(
            build_strategy(&args(&["--preset", "turkey"])).unwrap(),
            Strategy::preset("turkey").unwrap()
        );
    }

    #[test]
    fn overrides_apply() {
        let s = build_strategy(&args(&[
            "--preset",
            "turkey",
            "--split",
            "1",
            "--no-fake",
            "--dns-port",
            "5353",
            "--block-quic",
            "--split-sni",
        ]))
        .unwrap();
        assert_eq!(s.split_at, 1);
        assert!(s.split_at_sni);
        assert_eq!(s.fake_ttl, None);
        assert_eq!(s.dns.v4.unwrap().to_string(), "77.88.8.8:5353");
        assert!(s.block_quic);
        let s = build_strategy(&args(&["--preset", "turkey", "--no-dns"])).unwrap();
        assert!(!s.dns_enabled());
        let s = build_strategy(&args(&[
            "--preset",
            "turkey",
            "--doh",
            "https://example/dns-query",
        ]))
        .unwrap();
        assert_eq!(s.doh, vec!["https://example/dns-query".to_string()]);
        let s = build_strategy(&args(&["--preset", "turkey", "--no-doh"])).unwrap();
        assert!(s.doh.is_empty() && s.dns.enabled());
        assert!(build_strategy(&args(&["--preset", "nope"])).is_err());
    }

    #[test]
    fn log_rotation() {
        let dir = std::env::temp_dir().join(format!("splinter-log-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("splinter.log");
        std::fs::write(&log, vec![b'x'; 100]).unwrap();
        rotate_log(&log, 1000);
        assert!(log.exists(), "small log stays");
        rotate_log(&log, 10);
        assert!(!log.exists());
        assert_eq!(
            std::fs::read(dir.join("splinter.log.old")).unwrap().len(),
            100
        );
        // A second rotation replaces the old copy.
        std::fs::write(&log, b"new").unwrap();
        rotate_log(&log, 1);
        assert_eq!(std::fs::read(dir.join("splinter.log.old")).unwrap(), b"new");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn new_technique_flags() {
        let s = build_strategy(&args(&[
            "--preset",
            "turkey",
            "--split-pos",
            "1,midsld+1",
            "--auto-ttl",
            "2",
            "--fooling",
            "badseq,badsum",
            "--fake-repeats",
            "3",
            "--fake-split",
            "--host-case",
            "--host-mix",
        ]))
        .unwrap();
        assert_eq!(s.split_pos.len(), 2);
        assert_eq!(s.split_pos[1].to_string(), "midsld+1");
        assert_eq!(s.auto_ttl, Some(2));
        assert_eq!(s.fooling, vec![Fooling::BadSeq, Fooling::BadSum]);
        assert_eq!(s.fake_repeats, 3);
        assert!(s.fake_split && s.host_case && s.host_mix);
        assert!(describe(&s).contains("split=1,midsld+1"));
        let s = build_strategy(&args(&["--preset", "chain", "--no-fake"])).unwrap();
        assert!(!s.desync().sends_decoys());
        assert!(describe(&Strategy::preset("chain").unwrap()).contains("chain=1"));
        assert!(Cli::try_parse_from(["splinter", "run", "--split-pos", "nope"]).is_err());
        assert!(Cli::try_parse_from(["splinter", "run", "--tlsrec", "nope"]).is_err());
        assert!(Cli::try_parse_from(["splinter", "test", "-6"]).is_ok());
        assert!(Cli::try_parse_from(["splinter", "gui", "--tray"]).is_ok());
    }

    #[test]
    fn tlsrec_flag_and_description() {
        let s = build_strategy(&args(&["--preset", "turkey", "--tlsrec", "1,midsld"])).unwrap();
        assert_eq!(
            s.tlsrec_pos
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>(),
            vec!["1", "midsld"]
        );
        // Combined with the preset's split and decoys.
        assert!(s.desync().sends_decoys() && s.split_at == 2);
        let d = describe(&s);
        assert!(d.contains("tlsrec=1,midsld"), "{d}");
        assert!(d.contains("split=2"), "{d}");
        let p = describe(&Strategy::preset("tlsrec").unwrap());
        assert!(
            p.contains("tlsrec=midsld") && p.contains("decoy=off"),
            "{p}"
        );
        assert!(p.contains("reverse=off") && p.contains("DoH"), "{p}");
        assert!(describe(&Strategy::preset("turkey").unwrap()).contains("tlsrec=off"));
        let s = build_strategy(&args(&["--preset", "tlsrec", "--tlsrec", "sni+1"])).unwrap();
        assert_eq!(s.tlsrec_pos[0].to_string(), "host+1");
    }

    #[test]
    fn finder_candidates_are_distinct_and_keep_dns() {
        let base = Strategy::preset("turkey").unwrap();
        let c = find::candidates(&base);
        assert!(c.len() >= 10);
        for (i, a) in c.iter().enumerate() {
            assert_eq!(a.strategy.dns, base.dns);
            assert!(splinter_core::filter::main_filter(&a.strategy).is_some());
            for b in &c[i + 1..] {
                assert_ne!(a.strategy, b.strategy, "{} == {}", a.name, b.name);
            }
        }
        // tlsrec candidates require full-flow tracking, so they come last.
        let split_at = c.len() - 3;
        assert!(c[..split_at].iter().all(|x| !x.strategy.tracks_flows()));
        assert!(c[split_at..].iter().all(|x| x.strategy.desync().tlsrec()));
        assert!(c[split_at..]
            .iter()
            .any(|x| x.strategy.tlsrec_pos.len() == 1
                && !x.strategy.desync().splits()
                && !x.strategy.desync().sends_decoys()));
        assert!(c[split_at..]
            .iter()
            .any(|x| x.strategy.desync().tlsrec() && x.strategy.desync().sends_decoys()));
        // A base with tlsrec does not leak it into the other candidates.
        let base = Strategy::preset("tlsrec").unwrap();
        let c = find::candidates(&base);
        assert!(!c[0].strategy.desync().tlsrec());
    }

    #[test]
    fn cli_is_consistent() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
