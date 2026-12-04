//! Interface texts in English and Turkish.

use crate::settings::Lang;

pub struct Texts {
    pub connected: &'static str,
    pub disconnected: &'static str,
    pub loading: &'static str,
    pub connecting: &'static str,
    pub disconnecting: &'static str,
    pub reconnecting: &'static str,
    pub sub_on: &'static str,
    pub sub_off: &'static str,
    pub autostart: &'static str,
    pub tray_at_login: &'static str,
    pub auto_reconnect: &'static str,
    pub auto_find: &'static str,
    pub find_button: &'static str,
    pub goodbye_running: &'static str,
    pub stop_it: &'static str,
    pub stopping_goodbye: &'static str,
    pub goodbye_error: &'static str,
    /// `{files}` = missing file names.
    pub missing_driver: &'static str,
    pub settings_custom: &'static str,
    pub settings_network_profile: &'static str,
    pub settings_default: &'static str,
    pub settings_network: &'static str,
    pub finding: &'static str,
    pub finding_network: &'static str,
    pub looking_up: &'static str,
    pub checking_blocked: &'static str,
    /// `{n}` = number of blocked sites.
    pub blocked_found: &'static str,
    /// `{i}` / `{n}`.
    pub trying: &'static str,
    /// `{ok}` / `{n}`.
    pub saved_best: &'static str,
    pub nothing_blocked: &'static str,
    pub nothing_works: &'static str,
    pub auto_reconnected: &'static str,
    pub footer: &'static str,
    pub tray_connect: &'static str,
    pub tray_disconnect: &'static str,
    pub tray_open: &'static str,
    pub tray_quit: &'static str,
    pub tip_on: &'static str,
    pub tip_off: &'static str,
    pub theme_tip: &'static str,
    pub lang_tip: &'static str,
}

pub const EN: Texts = Texts {
    connected: "Connected",
    disconnected: "Disconnected",
    loading: "Loading...",
    connecting: "Connecting...",
    disconnecting: "Disconnecting...",
    reconnecting: "Reconnecting...",
    sub_on: "Blocked sites open again.\nGames and other traffic are not touched.",
    sub_off: "Your connection is not changed.",
    autostart: "Connect when Windows starts",
    tray_at_login: "Open quietly in the tray",
    auto_reconnect: "Reconnect automatically",
    auto_find: "New network: find settings again",
    find_button: "Find the best settings for my ISP",
    goodbye_running: "GoodbyeDPI is running",
    stop_it: "Stop it",
    stopping_goodbye: "Stopping GoodbyeDPI...",
    goodbye_error: "GoodbyeDPI is running. Stop it first (button below).",
    missing_driver: "Missing {files} next to splinter.exe. Extract the whole ZIP folder first.",
    settings_custom: "Settings: found for your ISP",
    settings_network_profile: "Settings: found for this network",
    settings_default: "Settings: default (Turkey)",
    settings_network: "Network",
    finding: "Finding the best settings...",
    finding_network: "New network, finding settings...",
    looking_up: "Looking up test sites...",
    checking_blocked: "Checking what is blocked...",
    blocked_found: "{n} blocked sites found",
    trying: "Trying method {i}/{n}...",
    saved_best: "Saved the best method ({ok}/{n} blocked sites open).",
    nothing_blocked: "Nothing seems blocked right now. Keeping the defaults.",
    nothing_works: "No method opened the blocked sites. They may be blocked by IP.",
    auto_reconnected: "Connection dropped and was restored.",
    footer: "open source",
    tray_connect: "Connect",
    tray_disconnect: "Disconnect",
    tray_open: "Open Splinter",
    tray_quit: "Quit app",
    tip_on: "Splinter: connected",
    tip_off: "Splinter: disconnected",
    theme_tip: "Light / dark theme",
    lang_tip: "Türkçe",
};

pub const TR: Texts = Texts {
    connected: "Bağlı",
    disconnected: "Bağlı değil",
    loading: "Yükleniyor...",
    connecting: "Bağlanıyor...",
    disconnecting: "Bağlantı kesiliyor...",
    reconnecting: "Yeniden bağlanıyor...",
    sub_on: "Engelli siteler yeniden açılır.\nOyunlara ve diğer trafiğe dokunulmaz.",
    sub_off: "Bağlantınız değiştirilmiyor.",
    autostart: "Windows açılınca bağlan",
    tray_at_login: "Sessizce simge durumunda aç",
    auto_reconnect: "Otomatik yeniden bağlan",
    auto_find: "Yeni ağda ayarı yeniden bul",
    find_button: "İnternet sağlayıcım için en iyi ayarı bul",
    goodbye_running: "GoodbyeDPI çalışıyor",
    stop_it: "Durdur",
    stopping_goodbye: "GoodbyeDPI durduruluyor...",
    goodbye_error: "GoodbyeDPI çalışıyor. Önce onu durdurun (aşağıdaki düğme).",
    missing_driver: "splinter.exe yanında {files} bulunamadı. Önce ZIP dosyasının tamamını bir klasöre çıkartın.",
    settings_custom: "Ayar: sağlayıcınız için bulundu",
    settings_network_profile: "Ayar: bu ağ için bulundu",
    settings_default: "Ayar: varsayılan (Türkiye)",
    settings_network: "Ağ",
    finding: "En iyi ayar aranıyor...",
    finding_network: "Yeni ağ, ayar aranıyor...",
    looking_up: "Test siteleri aranıyor...",
    checking_blocked: "Neyin engelli olduğu kontrol ediliyor...",
    blocked_found: "{n} engelli site bulundu",
    trying: "Yöntem deneniyor {i}/{n}...",
    saved_best: "En iyi yöntem kaydedildi ({ok}/{n} engelli site açıldı).",
    nothing_blocked: "Şu an engelli bir şey görünmüyor. Varsayılan ayarlar kalıyor.",
    nothing_works: "Hiçbir yöntem engelli siteleri açmadı. IP ile engellenmiş olabilirler.",
    auto_reconnected: "Bağlantı koptu ve yeniden kuruldu.",
    footer: "açık kaynak",
    tray_connect: "Bağlan",
    tray_disconnect: "Bağlantıyı kes",
    tray_open: "Splinter'ı aç",
    tray_quit: "Uygulamadan çık",
    tip_on: "Splinter: bağlı",
    tip_off: "Splinter: bağlı değil",
    theme_tip: "Açık / koyu tema",
    lang_tip: "English",
};

pub fn texts(lang: Lang) -> &'static Texts {
    match lang {
        Lang::En => &EN,
        Lang::Tr => &TR,
    }
}

/// Windows display language: Turkish if the UI language is Turkish, else English.
pub fn system_lang() -> Lang {
    use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;
    // SAFETY: no arguments, returns a LANGID.
    let id = unsafe { GetUserDefaultUILanguage() };
    const LANG_TURKISH: u16 = 0x1f;
    if id & 0x3ff == LANG_TURKISH {
        Lang::Tr
    } else {
        Lang::En
    }
}

/// Replaces `{key}` placeholders.
pub fn fill(template: &str, args: &[(&str, usize)]) -> String {
    let mut s = template.to_string();
    for (k, v) in args {
        s = s.replace(&format!("{{{k}}}"), &v.to_string());
    }
    s
}
