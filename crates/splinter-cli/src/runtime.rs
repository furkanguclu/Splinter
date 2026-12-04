//! Runs the packet engine on a background thread.

use crate::doh::DohClient;
use anyhow::{Context, Result};
use splinter_core::engine::{dns_reply_packet, udp_payload};
use splinter_core::{filter, Direction, Engine, Stats, Strategy, Verdict};
use splinter_windivert::{Address, Library, Param, WinDivert, FLAG_DROP, LAYER_NETWORK};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

const PACKET_BUF: usize = 0xFFFF + 0x100;
const ERROR_NO_DATA: i32 = 232;
/// Parallel DNS-over-HTTPS lookups. Each may wait on a slow resolver, so
/// there are enough that a few stuck lookups never block all DNS.
const DOH_WORKERS: usize = 16;
/// Queries waiting for a worker. When full, new queries are dropped: the
/// system resolver retries them, which beats a queue that only grows.
const DOH_QUEUE: usize = 256;
/// A query older than this is not worth answering any more: the system's
/// resolver has already retried or given up.
const DOH_STALE: std::time::Duration = std::time::Duration::from_secs(3);
/// Consecutive receive errors after which the engine gives up (the driver
/// was probably unloaded or the handle broke); the service then restarts it.
const MAX_RECV_ERRORS: u32 = 200;
/// Driver queue for the main handle. Bigger than WinDivert's defaults
/// (4096 packets / 4 MiB) so a burst (a page load, a game patch download
/// with `tlsrec`) waits in the queue instead of being dropped while the
/// packet thread catches up.
const QUEUE_LENGTH: u64 = 8192;
const QUEUE_SIZE: u64 = 16 * 1024 * 1024;

type DnsJob = (Vec<u8>, Address, Instant);

/// Can stop a [`Runner`] from another thread (e.g. a Ctrl+C handler).
#[derive(Clone)]
pub struct Stopper {
    divert: Arc<WinDivert>,
    running: Arc<AtomicBool>,
}

impl Stopper {
    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
        self.divert.shutdown();
    }
}

pub struct Runner {
    stopper: Stopper,
    stats: Arc<Mutex<Stats>>,
    thread: Option<JoinHandle<()>>,
    _quic: Option<WinDivert>,
}

#[cfg(windows)]
pub fn flush_dns_cache() {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    match std::process::Command::new("ipconfig")
        .arg("/flushdns")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(_) => log::info!("Flushed the Windows DNS cache"),
        Err(e) => log::warn!("Could not flush DNS cache: {e}"),
    }
}

#[cfg(not(windows))]
pub fn flush_dns_cache() {}

impl Runner {
    /// Opens WinDivert with the strategy's filters and starts processing.
    pub fn start(strategy: Strategy) -> Result<Runner> {
        let main_filter =
            filter::main_filter(&strategy).context("nothing to do: every technique is disabled")?;
        let lib = Library::load()?;
        let divert = Arc::new(WinDivert::open(&lib, &main_filter, LAYER_NETWORK, 0, 0)?);
        for (param, value) in [
            (Param::QueueLength, QUEUE_LENGTH),
            (Param::QueueSize, QUEUE_SIZE),
        ] {
            if let Err(e) = divert.set_param(param, value) {
                log::debug!("could not set WinDivert {param:?}: {e}");
            }
        }
        log::debug!(
            "capturing {} packets",
            if filter::needs_inbound(&strategy) {
                "outbound and some inbound"
            } else {
                "outbound only"
            }
        );
        let quic = if strategy.block_quic {
            Some(WinDivert::open(
                &lib,
                filter::quic_filter(),
                LAYER_NETWORK,
                0,
                FLAG_DROP,
            )?)
        } else {
            None
        };
        if strategy.dns_enabled() {
            flush_dns_cache();
        }
        let doh_tx = (!strategy.doh.is_empty()).then(|| start_doh_workers(&strategy, &divert));
        let stopper = Stopper {
            divert: Arc::clone(&divert),
            running: Arc::new(AtomicBool::new(true)),
        };
        let stats = Arc::new(Mutex::new(Stats::default()));
        let thread = {
            let running = Arc::clone(&stopper.running);
            let stats = Arc::clone(&stats);
            std::thread::Builder::new()
                .name("splinter-engine".into())
                .spawn(move || {
                    packet_loop(&divert, &running, Engine::new(strategy), &stats, doh_tx)
                })?
        };
        Ok(Runner {
            stopper,
            stats,
            thread: Some(thread),
            _quic: quic,
        })
    }

    pub fn stopper(&self) -> Stopper {
        self.stopper.clone()
    }

    pub fn stats(&self) -> Stats {
        *self.stats.lock().unwrap()
    }

    /// False once the packet thread has ended without being asked to stop
    /// (or after [`stop`](Self::stop)).
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn is_alive(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }

    /// Blocks until the runner is stopped through a [`Stopper`].
    pub fn wait(mut self) -> Stats {
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        self.stats()
    }

    pub fn stop(self) -> Stats {
        self.stopper.stop();
        self.wait()
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        if let Some(t) = self.thread.take() {
            self.stopper.stop();
            let _ = t.join();
        }
    }
}

fn start_doh_workers(strategy: &Strategy, divert: &Arc<WinDivert>) -> mpsc::SyncSender<DnsJob> {
    let client = Arc::new(DohClient::new(strategy));
    let (tx, rx) = mpsc::sync_channel::<DnsJob>(DOH_QUEUE);
    let rx = Arc::new(Mutex::new(rx));
    for i in 0..DOH_WORKERS {
        let rx = Arc::clone(&rx);
        let client = Arc::clone(&client);
        let divert = Arc::clone(divert);
        let _ = std::thread::Builder::new()
            .name(format!("splinter-doh-{i}"))
            .spawn(move || loop {
                let job = rx.lock().unwrap().recv();
                let Ok((pkt, addr, queued)) = job else { break };
                if queued.elapsed() > DOH_STALE {
                    log::debug!("dropping a stale DNS query");
                    continue;
                }
                let Some(query) = udp_payload(&pkt) else {
                    continue;
                };
                let Some(answer) = client.resolve(query) else {
                    log::debug!("DNS query could not be answered");
                    continue;
                };
                if let Some(reply) = dns_reply_packet(&pkt, &answer) {
                    let mut a = addr;
                    a.set_outbound(false);
                    a.set_checksums_valid();
                    if let Err(e) = divert.send(&reply, &a) {
                        log::debug!("DNS reply injection failed: {e}");
                    }
                }
            });
    }
    tx
}

/// Every captured packet waits for this thread, so it must not lose the CPU
/// to background work: a late packet is jitter in a game or a call.
#[cfg(windows)]
fn raise_thread_priority() {
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_HIGHEST,
    };
    // SAFETY: GetCurrentThread returns a pseudo-handle valid for this call.
    if unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST) } == 0 {
        log::debug!(
            "could not raise the packet thread priority: {}",
            std::io::Error::last_os_error()
        );
    }
}

#[cfg(not(windows))]
fn raise_thread_priority() {}

fn packet_loop(
    divert: &WinDivert,
    running: &AtomicBool,
    mut engine: Engine,
    stats: &Mutex<Stats>,
    doh_tx: Option<mpsc::SyncSender<DnsJob>>,
) {
    raise_thread_priority();
    let mut buf = vec![0u8; PACKET_BUF];
    let mut n: u64 = 0;
    let mut errors: u32 = 0;
    while running.load(Ordering::SeqCst) {
        let (len, addr) = match divert.recv(&mut buf) {
            Ok(r) => {
                errors = 0;
                r
            }
            Err(e)
                if !running.load(Ordering::SeqCst) || e.raw_os_error() == Some(ERROR_NO_DATA) =>
            {
                break
            }
            Err(e) => {
                errors += 1;
                if errors >= MAX_RECV_ERRORS {
                    log::error!("packet engine stopped after repeated receive errors: {e}");
                    break;
                }
                log::warn!("recv failed: {e}");
                std::thread::sleep(std::time::Duration::from_millis(5));
                continue;
            }
        };
        let pkt = &buf[..len];
        let dir = if addr.outbound() {
            Direction::Outbound
        } else {
            Direction::Inbound
        };
        let result = match engine.process(pkt, dir, Instant::now()) {
            Verdict::Pass => divert.send(pkt, &addr),
            Verdict::Drop => Ok(()),
            Verdict::Resolve => match &doh_tx {
                Some(tx) => {
                    match tx.try_send((pkt.to_vec(), addr, Instant::now())) {
                        Ok(()) => {}
                        Err(mpsc::TrySendError::Full(_)) => {
                            log::debug!("DNS queue full, dropping a query (it will be retried)");
                        }
                        Err(mpsc::TrySendError::Disconnected(_)) => {
                            log::warn!("DoH workers are gone; DNS query dropped");
                        }
                    }
                    Ok(())
                }
                None => divert.send(pkt, &addr),
            },
            Verdict::Inject(packets) => {
                let mut a = addr;
                a.set_checksums_valid();
                divert.send_batch(&packets, &a)
            }
        };
        if let Err(e) = result {
            log::debug!("send failed: {e}");
        }
        n += 1;
        if n.is_multiple_of(16) {
            *stats.lock().unwrap() = engine.stats();
        }
    }
    *stats.lock().unwrap() = engine.stats();
}
