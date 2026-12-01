//! The Splinter app: one big toggle, a status line and a tray icon.
//!
//! The GUI does not process packets itself. It controls the `Splinter`
//! Windows service, so the connection keeps working when the window is
//! closed, and survives the app being quit.

use crate::{config, elevate, find, service};
use anyhow::anyhow;
use eframe::egui::{self, Color32, Pos2, Rect, Sense, Stroke, Vec2};
use splinter_core::Strategy;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

const LOGO_PNG: &[u8] = include_bytes!("../../../assets/logo-256.png");

const BG_TOP: Color32 = Color32::from_rgb(0x17, 0x22, 0x3d);
const BG_BOTTOM: Color32 = Color32::from_rgb(0x0a, 0x0f, 0x1d);
const CYAN: Color32 = Color32::from_rgb(0x22, 0xd3, 0xee);
const LIME: Color32 = Color32::from_rgb(0xa3, 0xe6, 0x35);
const TRACK_OFF: Color32 = Color32::from_rgb(0x2a, 0x35, 0x50);
const TEXT: Color32 = Color32::from_rgb(0xe2, 0xe8, 0xf0);
const MUTED: Color32 = Color32::from_rgb(0x94, 0xa3, 0xb8);
const CARD: Color32 = Color32::from_rgb(0x15, 0x1e, 0x35);
const WARN: Color32 = Color32::from_rgb(0xfb, 0xbf, 0x24);
const ERROR: Color32 = Color32::from_rgb(0xf8, 0x71, 0x71);

enum Cmd {
    Toggle,
    SetAutostart(bool),
    StopGoodbye,
    Find,
}

enum UiMsg {
    Show,
    Quit,
}

#[derive(Default, Clone)]
struct Shared {
    state: Option<service::State>,
    autostart: bool,
    goodbye: bool,
    custom: bool,
    busy: Option<String>,
    error: Option<String>,
    note: Option<String>,
}

pub fn run() -> anyhow::Result<()> {
    if !elevate::is_elevated() {
        if elevate::relaunch_as_admin("gui") {
            return Ok(());
        }
        return Err(anyhow!(
            "Splinter needs Administrator rights to change network packets"
        ));
    }
    elevate::hide_own_console();

    let (rgba, w, h) = decode_png(LOGO_PNG);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Splinter")
            .with_inner_size([340.0, 540.0])
            .with_resizable(false)
            .with_maximize_button(false)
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
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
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

fn refresh(shared: &Mutex<Shared>) {
    let state = service::state();
    let autostart = service::auto_start();
    let goodbye = service::goodbyedpi_running();
    let custom = config::path().exists();
    let mut s = shared.lock().unwrap();
    s.state = Some(state);
    s.autostart = autostart;
    s.goodbye = goodbye;
    s.custom = custom;
}

fn set_busy(shared: &Mutex<Shared>, ctx: &egui::Context, busy: Option<&str>) {
    shared.lock().unwrap().busy = busy.map(str::to_string);
    ctx.request_repaint();
}

fn worker(rx: mpsc::Receiver<Cmd>, shared: Arc<Mutex<Shared>>, ctx: egui::Context) {
    for cmd in rx {
        let result = match cmd {
            Cmd::Toggle => {
                let running = matches!(
                    service::state(),
                    service::State::Running | service::State::Starting
                );
                if running {
                    set_busy(&shared, &ctx, Some("Disconnecting..."));
                    service::stop()
                } else if service::goodbyedpi_running() {
                    Err(anyhow!(
                        "GoodbyeDPI is running. Stop it first (button below)."
                    ))
                } else {
                    set_busy(&shared, &ctx, Some("Connecting..."));
                    let first_time = service::state() == service::State::NotInstalled;
                    // First connect: start with Windows by default, like most VPN apps.
                    let r = if first_time {
                        service::install(true)
                    } else {
                        Ok(())
                    };
                    r.and_then(|_| service::start())
                }
            }
            Cmd::SetAutostart(on) => service::set_auto_start(on),
            Cmd::StopGoodbye => {
                set_busy(&shared, &ctx, Some("Stopping GoodbyeDPI..."));
                let r = service::stop_goodbyedpi();
                std::thread::sleep(Duration::from_secs(1));
                r
            }
            Cmd::Find => run_finder(&shared, &ctx),
        };
        {
            let mut s = shared.lock().unwrap();
            s.busy = None;
            s.error = result.err().map(|e| format!("{e:#}"));
        }
        refresh(&shared);
        ctx.request_repaint();
    }
}

fn run_finder(shared: &Mutex<Shared>, ctx: &egui::Context) -> anyhow::Result<()> {
    if service::goodbyedpi_running() {
        return Err(anyhow!(
            "GoodbyeDPI is running. Stop it first (button below)."
        ));
    }
    let was_running = service::state() == service::State::Running;
    set_busy(shared, ctx, Some("Finding the best settings..."));
    service::stop()?;
    let base = Strategy::preset("turkey").expect("preset");
    let report = find::find(&base, &find::default_sites(), &mut |p| {
        let text = match p {
            find::Progress::Resolving => "Looking up test sites...".to_string(),
            find::Progress::Baseline => "Checking what is blocked...".to_string(),
            find::Progress::Blocked(b) => format!("{} blocked sites found", b.len()),
            find::Progress::Trying { index, total, .. } => {
                format!("Trying method {}/{total}...", index + 1)
            }
            find::Progress::Tried { .. } => return,
        };
        set_busy(shared, ctx, Some(&text));
    });
    let note = match report {
        Ok(r) => match r.best {
            Some((cand, ok)) => {
                config::save(&cand.strategy, &format!("Found by the app: {}", cand.name))?;
                format!(
                    "Saved the best method ({ok}/{} blocked sites open).",
                    r.blocked.len()
                )
            }
            None if r.blocked.is_empty() => {
                "Nothing seems blocked right now. Keeping the defaults.".into()
            }
            None => "No method opened the blocked sites. They may be blocked by IP.".into(),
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
        set_busy(shared, ctx, Some("Reconnecting..."));
        service::start()?;
    }
    Ok(())
}

struct App {
    shared: Arc<Mutex<Shared>>,
    tx: mpsc::Sender<Cmd>,
    ui_rx: mpsc::Receiver<UiMsg>,
    tray: Option<TrayIcon>,
    tray_toggle: MenuItem,
    icon_on: tray_icon::Icon,
    icon_off: tray_icon::Icon,
    tray_shown_on: Option<bool>,
    logo: egui::TextureHandle,
    quitting: bool,
    toggle_id: tray_icon::menu::MenuId,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let ctx = cc.egui_ctx.clone();
        ctx.set_visuals(egui::Visuals::dark());

        let (rgba, w, h) = decode_png(LOGO_PNG);
        let logo = ctx.load_texture(
            "logo",
            egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba),
            egui::TextureOptions::LINEAR,
        );

        let shared = Arc::new(Mutex::new(Shared::default()));
        let (tx, rx) = mpsc::channel();
        {
            let shared = Arc::clone(&shared);
            let ctx = ctx.clone();
            std::thread::spawn(move || worker(rx, shared, ctx));
        }
        {
            let shared = Arc::clone(&shared);
            let ctx = ctx.clone();
            std::thread::spawn(move || loop {
                refresh(&shared);
                ctx.request_repaint();
                std::thread::sleep(Duration::from_millis(1500));
            });
        }

        // Tray icon and menu.
        let (icon_on, icon_off) = tray_icons();
        let tray_toggle = MenuItem::new("Connect", true, None);
        let open = MenuItem::new("Open Splinter", true, None);
        let quit = MenuItem::new("Quit app", true, None);
        let menu = Menu::new();
        let _ = menu.append(&tray_toggle);
        let _ = menu.append(&open);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&quit);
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
                open.id().clone(),
                quit.id().clone(),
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

        let toggle_id = tray_toggle.id().clone();
        Self {
            shared,
            tx,
            ui_rx,
            tray,
            tray_toggle,
            icon_on,
            icon_off,
            tray_shown_on: None,
            logo,
            quitting: false,
            toggle_id,
        }
    }

    fn update_tray(&mut self, on: bool) {
        if self.tray_shown_on == Some(on) {
            return;
        }
        self.tray_shown_on = Some(on);
        let _ = &self.toggle_id;
        self.tray_toggle
            .set_text(if on { "Disconnect" } else { "Connect" });
        if let Some(t) = &self.tray {
            let _ = t.set_icon(Some(if on {
                self.icon_on.clone()
            } else {
                self.icon_off.clone()
            }));
            let _ = t.set_tooltip(Some(if on {
                "Splinter: connected"
            } else {
                "Splinter: disconnected"
            }));
        }
    }
}

fn lerp(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let f = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    Color32::from_rgb(f(a.r(), b.r()), f(a.g(), b.g()), f(a.b(), b.b()))
}

/// Paints a vertical gradient over `rect`.
fn paint_background(painter: &egui::Painter, rect: Rect) {
    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(rect.left_top(), BG_TOP);
    mesh.colored_vertex(rect.right_top(), BG_TOP);
    mesh.colored_vertex(rect.left_bottom(), BG_BOTTOM);
    mesh.colored_vertex(rect.right_bottom(), BG_BOTTOM);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(1, 3, 2);
    painter.add(egui::Shape::mesh(mesh));
}

/// A pill filled with a horizontal cyan-to-lime gradient, faded from the
/// "off" color by `t` (0 = off, 1 = on).
fn paint_pill(painter: &egui::Painter, rect: Rect, t: f32) {
    let r = rect.height() / 2.0;
    let c = rect.center();
    let left_c = Pos2::new(rect.left() + r, c.y);
    let right_c = Pos2::new(rect.right() - r, c.y);
    let color_at = |x: f32| {
        let g = lerp(CYAN, LIME, (x - rect.left()) / rect.width());
        lerp(TRACK_OFF, g, t)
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

fn toggle(ui: &mut egui::Ui, id: &str, on: bool, size: Vec2) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let t = ui
        .ctx()
        .animate_bool_with_time(ui.scope_id().with(id), on, 0.22);
    let painter = ui.painter();
    paint_pill(painter, rect, t);
    let r = rect.height() / 2.0;
    let knob_x = egui::lerp((rect.left() + r)..=(rect.right() - r), t);
    let knob = Pos2::new(knob_x, rect.center().y);
    painter.circle_filled(
        knob + Vec2::new(0.0, 2.0),
        r * 0.78,
        Color32::from_black_alpha(60),
    );
    painter.circle_filled(
        knob,
        r * 0.78,
        lerp(Color32::from_rgb(0xcb, 0xd5, 0xe1), Color32::WHITE, t),
    );
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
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
        let full = ui.max_rect();
        paint_background(ui.painter(), full);

        let on = shared_on(&s);
        let connecting = s
            .busy
            .as_deref()
            .is_some_and(|b| b.starts_with("Connecting"));

        ui.vertical_centered(|ui| {
            ui.add_space(34.0);
            ui.add(egui::Image::new(egui::load::SizedTexture::new(
                self.logo.id(),
                Vec2::splat(64.0),
            )));
            ui.add_space(8.0);
            ui.label(
                egui::RichText::new("Splinter")
                    .size(22.0)
                    .strong()
                    .color(TEXT),
            );
            ui.add_space(40.0);

            let enabled = s.busy.is_none() && s.state.is_some();
            let resp = toggle(ui, "main-toggle", on || connecting, Vec2::new(150.0, 84.0));
            if resp.clicked() && enabled {
                let _ = self.tx.send(Cmd::Toggle);
            }
            ui.add_space(26.0);

            let (title, color) = if let Some(b) = &s.busy {
                (b.clone(), TEXT)
            } else if on {
                ("Connected".to_string(), LIME)
            } else if s.state.is_none() {
                ("Loading...".to_string(), MUTED)
            } else {
                ("Disconnected".to_string(), TEXT)
            };
            ui.label(egui::RichText::new(title).size(24.0).strong().color(color));
            ui.add_space(6.0);
            let sub = if on {
                "Blocked sites open again.\nGames and other traffic are not touched."
            } else {
                "Your connection is not changed."
            };
            ui.label(egui::RichText::new(sub).size(13.0).color(MUTED));
            if s.busy.is_some() {
                ui.add_space(8.0);
                ui.add(egui::Spinner::new().size(16.0).color(CYAN));
            }
            if let Some(e) = &s.error {
                ui.add_space(10.0);
                ui.label(egui::RichText::new(e).size(12.5).color(ERROR));
            }
            if let Some(n) = &s.note {
                ui.add_space(10.0);
                ui.label(egui::RichText::new(n).size(12.5).color(CYAN));
            }
        });

        // Bottom card with the few settings there are.
        let card = Rect::from_min_max(
            Pos2::new(full.left() + 16.0, full.bottom() - 150.0),
            Pos2::new(full.right() - 16.0, full.bottom() - 34.0),
        );
        ui.painter().rect_filled(card, 14.0, CARD);
        ui.painter().rect_stroke(
            card,
            14.0,
            Stroke::new(1.0, Color32::from_white_alpha(10)),
            egui::StrokeKind::Inside,
        );
        let inner = card.shrink2(Vec2::new(16.0, 12.0));
        ui.scope_builder(egui::UiBuilder::new().max_rect(inner), |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("Connect when Windows starts")
                        .size(13.5)
                        .color(TEXT),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let installed = !matches!(s.state, Some(service::State::NotInstalled) | None);
                    let auto = s.autostart || !installed;
                    if toggle(ui, "autostart", auto, Vec2::new(40.0, 22.0)).clicked()
                        && s.busy.is_none()
                    {
                        let _ = self.tx.send(Cmd::SetAutostart(!auto));
                    }
                });
            });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let label = egui::RichText::new("Find the best settings for my ISP")
                    .size(13.5)
                    .color(CYAN);
                if ui
                    .add_enabled(s.busy.is_none(), egui::Button::new(label).frame(false))
                    .clicked()
                {
                    self.shared.lock().unwrap().note = None;
                    let _ = self.tx.send(Cmd::Find);
                }
            });
            ui.add_space(6.0);
            if s.goodbye {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("GoodbyeDPI is running")
                            .size(12.5)
                            .color(WARN),
                    );
                    let b =
                        egui::Button::new(egui::RichText::new("Stop it").size(12.5).color(TEXT));
                    if ui.add_enabled(s.busy.is_none(), b).clicked() {
                        let _ = self.tx.send(Cmd::StopGoodbye);
                    }
                });
            } else {
                let mode = if s.custom {
                    "Settings: found for your ISP"
                } else {
                    "Settings: default (Turkey)"
                };
                ui.label(egui::RichText::new(mode).size(12.0).color(MUTED));
            }
        });

        let footer = Pos2::new(full.center().x, full.bottom() - 16.0);
        ui.painter().text(
            footer,
            egui::Align2::CENTER_CENTER,
            format!("v{}  ·  open source", env!("CARGO_PKG_VERSION")),
            egui::FontId::proportional(11.0),
            Color32::from_rgb(0x64, 0x74, 0x8b),
        );
    }
}

fn shared_on(s: &Shared) -> bool {
    matches!(s.state, Some(service::State::Running))
}
