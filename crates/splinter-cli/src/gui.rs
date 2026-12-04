//! The Splinter app: one big toggle, a status line, a few settings and a
//! tray icon. English or Turkish, light or dark.
//!
//! The GUI does not process packets itself. It controls the `Splinter`
//! Windows service, so the connection keeps working when the window is
//! closed, and survives the app being quit.

use crate::i18n::{self, Texts};
use crate::settings::{self, AppSettings, Lang, Source, SvcPhase, SvcStatus, Theme};
use crate::{autostart, config, elevate, find, netwatch, service};
use anyhow::anyhow;
use eframe::egui::{self, Color32, Pos2, Rect, Sense, Stroke, Vec2};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

const LOGO_PNG: &[u8] = include_bytes!("../../../assets/logo-256.png");

/// Colors of one theme.
struct Palette {
    bg_top: Color32,
    bg_bottom: Color32,
    accent_a: Color32,
    accent_b: Color32,
    track_off: Color32,
    knob_off: Color32,
    text: Color32,
    muted: Color32,
    card: Color32,
    card_stroke: Color32,
    ok: Color32,
    warn: Color32,
    error: Color32,
    footer: Color32,
}

const DARK: Palette = Palette {
    bg_top: Color32::from_rgb(0x17, 0x22, 0x3d),
    bg_bottom: Color32::from_rgb(0x0a, 0x0f, 0x1d),
    accent_a: Color32::from_rgb(0x22, 0xd3, 0xee),
    accent_b: Color32::from_rgb(0xa3, 0xe6, 0x35),
    track_off: Color32::from_rgb(0x2a, 0x35, 0x50),
    knob_off: Color32::from_rgb(0xcb, 0xd5, 0xe1),
    text: Color32::from_rgb(0xe2, 0xe8, 0xf0),
    muted: Color32::from_rgb(0x94, 0xa3, 0xb8),
    card: Color32::from_rgb(0x15, 0x1e, 0x35),
    card_stroke: Color32::from_rgba_premultiplied(10, 10, 10, 10),
    ok: Color32::from_rgb(0xa3, 0xe6, 0x35),
    warn: Color32::from_rgb(0xfb, 0xbf, 0x24),
    error: Color32::from_rgb(0xf8, 0x71, 0x71),
    footer: Color32::from_rgb(0x64, 0x74, 0x8b),
};

const LIGHT: Palette = Palette {
    bg_top: Color32::from_rgb(0xf8, 0xfa, 0xfc),
    bg_bottom: Color32::from_rgb(0xe2, 0xe8, 0xf0),
    accent_a: Color32::from_rgb(0x06, 0xb6, 0xd4),
    accent_b: Color32::from_rgb(0x84, 0xcc, 0x16),
    track_off: Color32::from_rgb(0xcb, 0xd5, 0xe1),
    knob_off: Color32::WHITE,
    text: Color32::from_rgb(0x0f, 0x17, 0x2a),
    muted: Color32::from_rgb(0x47, 0x55, 0x69),
    card: Color32::WHITE,
    card_stroke: Color32::from_rgba_premultiplied(0, 0, 0, 18),
    ok: Color32::from_rgb(0x4d, 0x7c, 0x0f),
    warn: Color32::from_rgb(0xb4, 0x53, 0x09),
    error: Color32::from_rgb(0xdc, 0x26, 0x26),
    footer: Color32::from_rgb(0x64, 0x74, 0x8b),
};

fn palette(t: Theme) -> &'static Palette {
    match t {
        Theme::Dark => &DARK,
        Theme::Light => &LIGHT,
    }
}

enum Cmd {
    Toggle,
    SetAutostart(bool),
    SetTrayAtLogin(bool),
    StopGoodbye,
    Find,
    /// The service died and Windows did not bring it back: start it again.
    Reconnect,
    /// A service from an older folder is running: switch it to this exe.
    RelocateRunning,
}

enum UiMsg {
    Show,
    Quit,
}

#[derive(Default, Clone)]
struct Shared {
    state: Option<service::State>,
    autostart: bool,
    tray_task: bool,
    goodbye: bool,
    /// Where the active (or next) settings come from.
    source: Source,
    svc: SvcStatus,
    busy: Option<String>,
    connecting: bool,
    error: Option<String>,
    note: Option<String>,
    lang: Lang,
}

pub fn run(tray: bool) -> anyhow::Result<()> {
    // Already running (in the tray)? Ask that copy to show its window, before
    // any UAC prompt: the event it waits on is open to normal processes.
    if elevate::signal_running_instance() {
        return Ok(());
    }
    if !elevate::is_elevated() {
        if elevate::relaunch_as_admin(if tray { "gui --tray" } else { "gui" }) {
            return Ok(());
        }
        return Err(anyhow!(
            "Splinter needs Administrator rights to change network packets"
        ));
    }
    elevate::hide_own_console();
    let Some(show_signal) = elevate::claim_instance() else {
        // Already running: that copy now shows its window.
        return Ok(());
    };

    let (rgba, w, h) = decode_png(LOGO_PNG);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Splinter")
            .with_inner_size([360.0, 680.0])
            .with_resizable(false)
            .with_maximize_button(false)
            .with_visible(!tray)
            .with_icon(Arc::new(egui::IconData {
                rgba,
                width: w,
                height: h,
            })),
        centered: true,
        ..Default::default()
    };
    eframe::run_native(
        "Splinter",
        options,
        Box::new(move |cc| Ok(Box::new(App::new(cc, show_signal)))),
    )
    .map_err(|e| anyhow!("could not open the window: {e}"))
}

fn decode_png(bytes: &[u8]) -> (Vec<u8>, u32, u32) {
    let img = image::load_from_memory_with_format(bytes, image::ImageFormat::Png)
        .expect("embedded logo is a valid PNG")
        .to_rgba8();
    let (w, h) = img.dimensions();
    (img.into_raw(), w, h)
}

fn tray_icons() -> (tray_icon::Icon, tray_icon::Icon) {
    let img = image::load_from_memory_with_format(LOGO_PNG, image::ImageFormat::Png)
        .expect("embedded logo")
        .to_rgba8();
    let small = image::imageops::resize(&img, 32, 32, image::imageops::FilterType::Lanczos3);
    let on = small.clone().into_raw();
    let mut off = small.into_raw();
    for px in off.chunks_mut(4) {
        let g = (0.3 * f32::from(px[0]) + 0.59 * f32::from(px[1]) + 0.11 * f32::from(px[2])) * 0.7;
        px[0] = g as u8;
        px[1] = g as u8;
        px[2] = g as u8;
    }
    (
        tray_icon::Icon::from_rgba(on, 32, 32).expect("icon"),
        tray_icon::Icon::from_rgba(off, 32, 32).expect("icon"),
    )
}

/// Refreshes the shared status. `local_source`: also work out which
/// settings would be used here when the service is not running (reads the
/// current network, so not on every tick).
fn refresh(shared: &Mutex<Shared>, local_source: bool) {
    let state = service::state();
    let autostart = service::auto_start();
    let goodbye = service::goodbyedpi_running();
    let svc = settings::read_status();
    let running = state == service::State::Running
        && matches!(svc.phase, SvcPhase::Running | SvcPhase::Finding);
    let source = if running {
        Some(svc.source)
    } else if local_source {
        Some(settings::strategy_for(netwatch::current().as_ref()).2)
    } else {
        None
    };
    let mut s = shared.lock().unwrap();
    s.state = Some(state);
    s.autostart = autostart;
    s.goodbye = goodbye;
    if let Some(src) = source {
        s.source = src;
    }
    s.svc = svc;
}

fn texts_of(shared: &Mutex<Shared>) -> &'static Texts {
    i18n::texts(shared.lock().unwrap().lang)
}

fn set_busy(shared: &Mutex<Shared>, ctx: &egui::Context, busy: Option<&str>) {
    shared.lock().unwrap().busy = busy.map(str::to_string);
    ctx.request_repaint();
}

fn check_driver_files(t: &Texts) -> anyhow::Result<()> {
    let missing = splinter_windivert::missing_files(&config::exe_dir());
    if missing.is_empty() {
        return Ok(());
    }
    Err(anyhow!(
        "{}",
        t.missing_driver.replace("{files}", &missing.join(", "))
    ))
}

fn worker(rx: mpsc::Receiver<Cmd>, shared: Arc<Mutex<Shared>>, ctx: egui::Context) {
    for cmd in rx {
        let t = texts_of(&shared);
        let result = match cmd {
            Cmd::Toggle => {
                let running = matches!(
                    service::state(),
                    service::State::Running | service::State::Starting
                ) && service::points_to_current_exe();
                if running {
                    set_busy(&shared, &ctx, Some(t.disconnecting));
                    service::stop()
                } else if service::goodbyedpi_running() {
                    Err(anyhow!(t.goodbye_error))
                } else if let Err(e) = check_driver_files(t) {
                    Err(e)
                } else {
                    shared.lock().unwrap().connecting = true;
                    set_busy(&shared, &ctx, Some(t.connecting));
                    let first_time = service::state() == service::State::NotInstalled;
                    // First connect: start with Windows by default, like most VPN apps.
                    let r = if first_time {
                        service::install_first()
                    } else {
                        Ok(())
                    };
                    r.and_then(|_| service::start())
                }
            }
            Cmd::Reconnect => {
                set_busy(&shared, &ctx, Some(t.reconnecting));
                let r = check_driver_files(t).and_then(|_| service::start());
                if r.is_ok() {
                    shared.lock().unwrap().note = Some(t.auto_reconnected.to_string());
                }
                r
            }
            Cmd::RelocateRunning => {
                set_busy(&shared, &ctx, Some(t.reconnecting));
                check_driver_files(t).and_then(|_| service::start())
            }
            Cmd::SetAutostart(on) => {
                check_driver_files(t).and_then(|_| service::set_auto_start(on))
            }
            Cmd::SetTrayAtLogin(on) => {
                let r = autostart::set(on);
                shared.lock().unwrap().tray_task = autostart::enabled();
                r
            }
            Cmd::StopGoodbye => {
                set_busy(&shared, &ctx, Some(t.stopping_goodbye));
                let r = service::stop_goodbyedpi();
                std::thread::sleep(Duration::from_secs(1));
                r
            }
            Cmd::Find => run_finder(&shared, &ctx, t),
        };
        {
            let mut s = shared.lock().unwrap();
            s.busy = None;
            s.connecting = false;
            s.error = result.err().map(|e| format!("{e:#}"));
        }
        refresh(&shared, true);
        ctx.request_repaint();
    }
}

fn run_finder(shared: &Mutex<Shared>, ctx: &egui::Context, t: &Texts) -> anyhow::Result<()> {
    check_driver_files(t)?;
    if service::goodbyedpi_running() {
        return Err(anyhow!(t.goodbye_error));
    }
    let was_running = service::state() == service::State::Running;
    set_busy(shared, ctx, Some(t.finding));
    service::stop()?;
    let base = config::load_or_default();
    let report = find::find(&base, &find::default_sites(), &mut |p| {
        let text = match p {
            find::Progress::Resolving => t.looking_up.to_string(),
            find::Progress::Baseline => t.checking_blocked.to_string(),
            find::Progress::Blocked(b) => i18n::fill(t.blocked_found, &[("n", b.len())]),
            find::Progress::Trying { index, total, .. } => {
                i18n::fill(t.trying, &[("i", index + 1), ("n", total)])
            }
            find::Progress::Tried { .. } => return,
        };
        set_busy(shared, ctx, Some(&text));
    });
    let note = match report {
        Ok(r) => match r.best {
            Some((cand, ok)) => {
                let why = format!("Found by the app: {}", cand.name);
                config::save(&cand.strategy, &why)?;
                if let Some(net) = netwatch::current() {
                    settings::save_profile(&net, &cand.strategy, &why)?;
                }
                i18n::fill(t.saved_best, &[("ok", ok), ("n", r.blocked.len())])
            }
            None if r.blocked.is_empty() => t.nothing_blocked.into(),
            None => t.nothing_works.into(),
        },
        Err(e) => {
            if was_running {
                let _ = service::start();
            }
            return Err(e);
        }
    };
    shared.lock().unwrap().note = Some(note);
    if was_running {
        set_busy(shared, ctx, Some(t.reconnecting));
        service::start()?;
    }
    Ok(())
}

/// Background loop: keeps the status fresh and, as a last resort, restarts
/// a service that died and was not restarted by Windows.
fn watcher(shared: Arc<Mutex<Shared>>, tx: mpsc::Sender<Cmd>, ctx: egui::Context) {
    // Windows' own recovery restarts the service after 5 s; only step in if
    // it stays down much longer than that.
    const GRACE: Duration = Duration::from_secs(20);
    let mut stopped_since: Option<Instant> = None;
    let mut last_try: Option<Instant> = None;
    let mut tick: u32 = 0;
    loop {
        refresh(&shared, tick.is_multiple_of(4));
        tick = tick.wrapping_add(1);
        ctx.request_repaint();
        let s = shared.lock().unwrap().clone();
        let crashed = s.state == Some(service::State::Stopped)
            && matches!(s.svc.phase, SvcPhase::Running | SvcPhase::Finding)
            && s.busy.is_none()
            && !s.goodbye;
        stopped_since = if crashed {
            stopped_since.or(Some(Instant::now()))
        } else {
            None
        };
        let due = stopped_since.is_some_and(|t| t.elapsed() >= GRACE)
            && last_try.is_none_or(|t| t.elapsed() >= GRACE * 3);
        if due && settings::load().auto_reconnect {
            last_try = Some(Instant::now());
            let _ = tx.send(Cmd::Reconnect);
        }
        std::thread::sleep(Duration::from_millis(1500));
    }
}

struct App {
    shared: Arc<Mutex<Shared>>,
    tx: mpsc::Sender<Cmd>,
    ui_rx: mpsc::Receiver<UiMsg>,
    tray: Option<TrayIcon>,
    tray_toggle: MenuItem,
    tray_open: MenuItem,
    tray_quit: MenuItem,
    icon_on: tray_icon::Icon,
    icon_off: tray_icon::Icon,
    tray_shown: Option<(bool, Lang)>,
    logo: egui::TextureHandle,
    quitting: bool,
    prefs: AppSettings,
    lang: Lang,
    theme_applied: Option<Theme>,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>, show_signal: elevate::ShowSignal) -> Self {
        let ctx = cc.egui_ctx.clone();
        let prefs = settings::load();
        let lang = prefs.language.unwrap_or_else(i18n::system_lang);
        let t = i18n::texts(lang);

        let (rgba, w, h) = decode_png(LOGO_PNG);
        let logo = ctx.load_texture(
            "logo",
            egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba),
            egui::TextureOptions::LINEAR,
        );

        let driver_err = check_driver_files(t).err().map(|e| format!("{e:#}"));
        let shared = Arc::new(Mutex::new(Shared {
            lang,
            error: driver_err.clone(),
            ..Shared::default()
        }));
        let (tx, rx) = mpsc::channel();
        if driver_err.is_none()
            && matches!(
                service::state(),
                service::State::Running | service::State::Starting
            )
            && !service::points_to_current_exe()
        {
            let _ = tx.send(Cmd::RelocateRunning);
        }
        {
            let shared = Arc::clone(&shared);
            let ctx = ctx.clone();
            std::thread::spawn(move || worker(rx, shared, ctx));
        }
        {
            let shared = Arc::clone(&shared);
            let ctx = ctx.clone();
            let tx = tx.clone();
            std::thread::spawn(move || watcher(shared, tx, ctx));
        }
        {
            // Querying Task Scheduler is slow-ish: once at start, then after changes.
            let shared = Arc::clone(&shared);
            let ctx = ctx.clone();
            std::thread::spawn(move || {
                let on = autostart::enabled();
                shared.lock().unwrap().tray_task = on;
                ctx.request_repaint();
            });
        }

        // Tray icon and menu.
        let (icon_on, icon_off) = tray_icons();
        let tray_toggle = MenuItem::new(t.tray_connect, true, None);
        let tray_open = MenuItem::new(t.tray_open, true, None);
        let tray_quit = MenuItem::new(t.tray_quit, true, None);
        let menu = Menu::new();
        let _ = menu.append(&tray_toggle);
        let _ = menu.append(&tray_open);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&tray_quit);
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_tooltip("Splinter")
            .with_icon(icon_off.clone())
            .build()
            .map_err(|e| log::warn!("tray icon unavailable: {e}"))
            .ok();

        let (ui_tx, ui_rx) = mpsc::channel();
        {
            let ids = (
                tray_toggle.id().clone(),
                tray_open.id().clone(),
                tray_quit.id().clone(),
            );
            let ui_tx = ui_tx.clone();
            let tx = tx.clone();
            let ctx = ctx.clone();
            MenuEvent::set_event_handler(Some(Arc::new(move |e: MenuEvent| {
                if e.id == ids.0 {
                    let _ = tx.send(Cmd::Toggle);
                } else if e.id == ids.1 {
                    let _ = ui_tx.send(UiMsg::Show);
                } else if e.id == ids.2 {
                    let _ = ui_tx.send(UiMsg::Quit);
                }
                ctx.request_repaint();
            })));
        }
        {
            let ui_tx = ui_tx.clone();
            let ctx = ctx.clone();
            TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
                let show = matches!(
                    e,
                    TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } | TrayIconEvent::DoubleClick { .. }
                );
                if show {
                    let _ = ui_tx.send(UiMsg::Show);
                    ctx.request_repaint();
                }
            }));
        }
        {
            // Another copy of the app was started: show this window instead.
            let ctx = ctx.clone();
            std::thread::spawn(move || {
                while show_signal.wait() {
                    if ui_tx.send(UiMsg::Show).is_err() {
                        break;
                    }
                    ctx.request_repaint();
                }
            });
        }

        Self {
            shared,
            tx,
            ui_rx,
            tray,
            tray_toggle,
            tray_open,
            tray_quit,
            icon_on,
            icon_off,
            tray_shown: None,
            logo,
            quitting: false,
            prefs,
            lang,
            theme_applied: None,
        }
    }

    fn update_tray(&mut self, on: bool) {
        if self.tray_shown == Some((on, self.lang)) {
            return;
        }
        self.tray_shown = Some((on, self.lang));
        let t = i18n::texts(self.lang);
        self.tray_toggle.set_text(if on {
            t.tray_disconnect
        } else {
            t.tray_connect
        });
        self.tray_open.set_text(t.tray_open);
        self.tray_quit.set_text(t.tray_quit);
        if let Some(tray) = &self.tray {
            let _ = tray.set_icon(Some(if on {
                self.icon_on.clone()
            } else {
                self.icon_off.clone()
            }));
            let _ = tray.set_tooltip(Some(if on { t.tip_on } else { t.tip_off }));
        }
    }

    fn save_prefs(&mut self) {
        if let Err(e) = settings::save(&self.prefs) {
            self.shared.lock().unwrap().error = Some(format!("{e:#}"));
        }
    }

    fn set_lang(&mut self, lang: Lang) {
        self.lang = lang;
        self.prefs.language = Some(lang);
        self.shared.lock().unwrap().lang = lang;
        self.save_prefs();
    }
}

fn lerp(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let f = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    Color32::from_rgb(f(a.r(), b.r()), f(a.g(), b.g()), f(a.b(), b.b()))
}

/// Paints a vertical gradient over `rect`.
fn paint_background(painter: &egui::Painter, rect: Rect, pal: &Palette) {
    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(rect.left_top(), pal.bg_top);
    mesh.colored_vertex(rect.right_top(), pal.bg_top);
    mesh.colored_vertex(rect.left_bottom(), pal.bg_bottom);
    mesh.colored_vertex(rect.right_bottom(), pal.bg_bottom);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(1, 3, 2);
    painter.add(egui::Shape::mesh(mesh));
}

/// A pill filled with a horizontal accent gradient, faded from the "off"
/// color by `t` (0 = off, 1 = on).
fn paint_pill(painter: &egui::Painter, rect: Rect, t: f32, pal: &Palette) {
    let r = rect.height() / 2.0;
    let c = rect.center();
    let left_c = Pos2::new(rect.left() + r, c.y);
    let right_c = Pos2::new(rect.right() - r, c.y);
    let color_at = |x: f32| {
        let g = lerp(pal.accent_a, pal.accent_b, (x - rect.left()) / rect.width());
        lerp(pal.track_off, g, t)
    };
    let mut pts = Vec::new();
    let steps = 24;
    for i in 0..=steps {
        let a = -std::f32::consts::FRAC_PI_2 + std::f32::consts::PI * i as f32 / steps as f32;
        pts.push(right_c + Vec2::new(a.cos(), a.sin()) * r);
    }
    for i in 0..=steps {
        let a = std::f32::consts::FRAC_PI_2 + std::f32::consts::PI * i as f32 / steps as f32;
        pts.push(left_c + Vec2::new(a.cos(), a.sin()) * r);
    }
    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(c, color_at(c.x));
    for p in &pts {
        mesh.colored_vertex(*p, color_at(p.x));
    }
    let n = pts.len() as u32;
    for i in 0..n {
        mesh.add_triangle(0, 1 + i, 1 + (i + 1) % n);
    }
    painter.add(egui::Shape::mesh(mesh));
}

fn toggle(ui: &mut egui::Ui, id: &str, on: bool, size: Vec2, pal: &Palette) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let t = ui
        .ctx()
        .animate_bool_with_time(ui.scope_id().with(id), on, 0.22);
    let painter = ui.painter();
    paint_pill(painter, rect, t, pal);
    let r = rect.height() / 2.0;
    let knob_x = egui::lerp((rect.left() + r)..=(rect.right() - r), t);
    let knob = Pos2::new(knob_x, rect.center().y);
    painter.circle_filled(
        knob + Vec2::new(0.0, 2.0),
        r * 0.78,
        Color32::from_black_alpha(60),
    );
    painter.circle_filled(knob, r * 0.78, lerp(pal.knob_off, Color32::WHITE, t));
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

/// Sun (switch to light) or moon (switch to dark) icon button.
fn theme_button(ui: &mut egui::Ui, theme: Theme, pal: &Palette) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(26.0), Sense::click());
    let c = rect.center();
    let painter = ui.painter();
    let color = if resp.hovered() { pal.text } else { pal.muted };
    match theme {
        Theme::Dark => {
            painter.circle_filled(c, 4.5, color);
            for i in 0..8 {
                let d = Vec2::angled(i as f32 * std::f32::consts::TAU / 8.0);
                painter.line_segment([c + d * 7.0, c + d * 10.0], Stroke::new(1.6, color));
            }
        }
        Theme::Light => {
            painter.circle_filled(c, 7.5, color);
            painter.circle_filled(c + Vec2::new(3.5, -3.0), 6.5, pal.bg_top);
        }
    }
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

/// A settings line with a label and a small switch. Returns true when clicked.
fn setting_row(ui: &mut egui::Ui, id: &str, label: &str, on: bool, pal: &Palette) -> bool {
    let mut clicked = false;
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(label).size(13.0).color(pal.text));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            clicked = toggle(ui, id, on, Vec2::new(40.0, 22.0), pal).clicked();
        });
    });
    clicked
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.theme_applied != Some(self.prefs.theme) {
            self.theme_applied = Some(self.prefs.theme);
            ctx.set_theme(match self.prefs.theme {
                Theme::Dark => egui::Theme::Dark,
                Theme::Light => egui::Theme::Light,
            });
        }
        while let Ok(msg) = self.ui_rx.try_recv() {
            match msg {
                UiMsg::Show => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                UiMsg::Quit => {
                    self.quitting = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
        let on = shared_on(&self.shared.lock().unwrap());
        self.update_tray(on);

        // Closing the window keeps Splinter in the tray, like most VPN apps.
        if ctx.input(|i| i.viewport().close_requested()) && !self.quitting {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let s = self.shared.lock().unwrap().clone();
        let t = i18n::texts(self.lang);
        let pal = palette(self.prefs.theme);
        let full = ui.max_rect();
        paint_background(ui.painter(), full, pal);

        // Top-right: language and theme.
        let bar = Rect::from_min_size(
            Pos2::new(full.right() - 120.0, full.top() + 8.0),
            Vec2::new(110.0, 28.0),
        );
        ui.scope_builder(egui::UiBuilder::new().max_rect(bar), |ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let next = match self.prefs.theme {
                    Theme::Dark => Theme::Light,
                    Theme::Light => Theme::Dark,
                };
                if theme_button(ui, self.prefs.theme, pal)
                    .on_hover_text(t.theme_tip)
                    .clicked()
                {
                    self.prefs.theme = next;
                    self.save_prefs();
                }
                ui.add_space(4.0);
                for lang in [Lang::En, Lang::Tr] {
                    let name = match lang {
                        Lang::En => "EN",
                        Lang::Tr => "TR",
                    };
                    let current = self.lang == lang;
                    let text = egui::RichText::new(name)
                        .size(12.5)
                        .strong()
                        .color(if current { pal.accent_a } else { pal.muted });
                    let resp = ui.add(egui::Button::new(text).frame(false));
                    if !current && resp.on_hover_text(t.lang_tip).clicked() {
                        self.set_lang(lang);
                    }
                }
            });
        });

        let on = shared_on(&s);
        let finding_here = on && s.svc.phase == SvcPhase::Finding;

        ui.vertical_centered(|ui| {
            ui.add_space(28.0);
            ui.add(egui::Image::new(egui::load::SizedTexture::new(
                self.logo.id(),
                Vec2::splat(64.0),
            )));
            ui.add_space(8.0);
            ui.label(
                egui::RichText::new("Splinter")
                    .size(22.0)
                    .strong()
                    .color(pal.text),
            );
            ui.add_space(30.0);

            let enabled = s.busy.is_none() && s.state.is_some();
            let resp = toggle(
                ui,
                "main-toggle",
                on || s.connecting,
                Vec2::new(150.0, 84.0),
                pal,
            );
            if resp.clicked() && enabled {
                let _ = self.tx.send(Cmd::Toggle);
            }
            ui.add_space(22.0);

            let (title, color) = if let Some(b) = &s.busy {
                (b.clone(), pal.text)
            } else if finding_here {
                (t.finding_network.to_string(), pal.text)
            } else if on {
                (t.connected.to_string(), pal.ok)
            } else if s.state.is_none() {
                (t.loading.to_string(), pal.muted)
            } else {
                (t.disconnected.to_string(), pal.text)
            };
            ui.label(egui::RichText::new(title).size(24.0).strong().color(color));
            ui.add_space(6.0);
            let sub = if on { t.sub_on } else { t.sub_off };
            ui.label(egui::RichText::new(sub).size(13.0).color(pal.muted));
            if s.busy.is_some() || finding_here {
                ui.add_space(8.0);
                ui.add(egui::Spinner::new().size(16.0).color(pal.accent_a));
            }
            if let Some(e) = &s.error {
                ui.add_space(10.0);
                ui.label(egui::RichText::new(e).size(12.5).color(pal.error));
            }
            if let Some(n) = &s.note {
                ui.add_space(10.0);
                ui.label(egui::RichText::new(n).size(12.5).color(pal.accent_a));
            }
        });

        // Bottom card with the few settings there are.
        let card = Rect::from_min_max(
            Pos2::new(full.left() + 16.0, full.bottom() - 262.0),
            Pos2::new(full.right() - 16.0, full.bottom() - 34.0),
        );
        ui.painter().rect_filled(card, 14.0, pal.card);
        ui.painter().rect_stroke(
            card,
            14.0,
            Stroke::new(1.0, pal.card_stroke),
            egui::StrokeKind::Inside,
        );
        let inner = card.shrink2(Vec2::new(16.0, 12.0));
        let idle = s.busy.is_none();
        ui.scope_builder(egui::UiBuilder::new().max_rect(inner), |ui| {
            ui.spacing_mut().item_spacing.y = 8.0;
            let installed = !matches!(s.state, Some(service::State::NotInstalled) | None);
            let auto = if installed {
                s.autostart
            } else {
                self.prefs.start_with_windows.unwrap_or(true)
            };
            if setting_row(ui, "autostart", t.autostart, auto, pal) && idle {
                if installed {
                    let _ = self.tx.send(Cmd::SetAutostart(!auto));
                } else {
                    // No service yet: remember it for the first connect.
                    self.prefs.start_with_windows = Some(!auto);
                    self.save_prefs();
                }
            }
            if setting_row(ui, "tray-login", t.tray_at_login, s.tray_task, pal) && idle {
                let _ = self.tx.send(Cmd::SetTrayAtLogin(!s.tray_task));
            }
            if setting_row(
                ui,
                "reconnect",
                t.auto_reconnect,
                self.prefs.auto_reconnect,
                pal,
            ) {
                self.prefs.auto_reconnect = !self.prefs.auto_reconnect;
                self.save_prefs();
            }
            if setting_row(
                ui,
                "auto-find",
                t.auto_find,
                self.prefs.auto_find_on_network_change,
                pal,
            ) {
                self.prefs.auto_find_on_network_change = !self.prefs.auto_find_on_network_change;
                self.save_prefs();
            }
            ui.add_space(2.0);
            let label = egui::RichText::new(t.find_button)
                .size(13.5)
                .color(pal.accent_a);
            if ui
                .add_enabled(idle, egui::Button::new(label).frame(false))
                .clicked()
            {
                self.shared.lock().unwrap().note = None;
                let _ = self.tx.send(Cmd::Find);
            }
            if s.goodbye {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(t.goodbye_running)
                            .size(12.5)
                            .color(pal.warn),
                    );
                    let b = egui::Button::new(
                        egui::RichText::new(t.stop_it).size(12.5).color(pal.text),
                    );
                    if ui.add_enabled(idle, b).clicked() {
                        let _ = self.tx.send(Cmd::StopGoodbye);
                    }
                });
            } else {
                let mode = match s.source {
                    Source::Network => t.settings_network_profile,
                    Source::Custom => t.settings_custom,
                    Source::Default => t.settings_default,
                };
                let line = if on && !s.svc.network.is_empty() {
                    format!("{mode}  ·  {}: {}", t.settings_network, s.svc.network)
                } else {
                    mode.to_string()
                };
                ui.label(egui::RichText::new(line).size(12.0).color(pal.muted));
            }
        });

        let footer = Pos2::new(full.center().x, full.bottom() - 16.0);
        ui.painter().text(
            footer,
            egui::Align2::CENTER_CENTER,
            format!("v{}  ·  {}", env!("CARGO_PKG_VERSION"), t.footer),
            egui::FontId::proportional(11.0),
            pal.footer,
        );
    }
}

fn shared_on(s: &Shared) -> bool {
    matches!(s.state, Some(service::State::Running))
}
