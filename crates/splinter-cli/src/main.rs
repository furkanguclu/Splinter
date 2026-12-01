//! `splinter`: command line interface, Windows service and GUI in one exe.

mod config;
mod doh;
#[cfg(windows)]
mod elevate;
mod find;
#[cfg(windows)]
mod gui;
mod runtime;
#[cfg(windows)]
mod service;

use anyhow::{bail, Context, Result};
use clap::{ArgAction, Args, Parser, Subcommand};
use splinter_core::filter;
use splinter_core::probe::ProbeConfig;
use splinter_core::strategy::PRESETS;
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
    Gui,
    /// Internal: entry point used by the Windows service.
    #[command(hide = true)]
    ServiceRun,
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

    /// Send split parts in normal order instead of reversed.
    #[arg(long)]
    no_reverse: bool,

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
    if a.no_reverse {
        s.reverse = false;
    }
    if let Some(ttl) = a.fake_ttl {
        s.fake_ttl = Some(ttl);
    }
    if a.no_fake {
        s.fake_ttl = None;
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
    let split = if s.split_at_sni {
        "inside SNI".to_string()
    } else {
        s.split_at.to_string()
    };
    format!(
        "split={split} reverse={} decoy={} udp-decoy={} quic-block={} dns={}{}",
        on_off(s.reverse),
        s.fake_ttl.map_or("off".to_string(), |t| format!("ttl {t}")),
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
        "Stopped. TLS: {}, HTTP: {}, QUIC: {}, Discord voice: {}, DNS redirected: {}, DNS via DoH: {}",
        st.tls_handled,
        st.http_handled,
        st.quic_handled,
        st.discord_voice_handled,
        st.dns_redirected,
        st.dns_doh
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
        ..Default::default()
    };
    println!(
        "Testing {} sites (DNS via a clean resolver, TLS handshake on port 443)...\n",
        sites.len()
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
    let base = Strategy::preset("turkey").expect("preset");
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
                let p = config::save(&cand.strategy, &format!("Found by `splinter find`: {}", cand.name))?;
                println!("Saved to {}", p.display());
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
            println!("Splinter service removed.");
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
        if let Ok(f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(config::exe_dir().join("splinter.log"))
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
        None | Some(Command::Gui) => open_gui(),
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

#[cfg(windows)]
fn open_gui() -> Result<()> {
    gui::run()
}

#[cfg(not(windows))]
fn open_gui() -> Result<()> {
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
    }

    #[test]
    fn cli_is_consistent() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
