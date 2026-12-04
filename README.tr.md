<p align="center">
  <img src="assets/logo-256.png" alt="Splinter logosu" width="128" height="128">
</p>

<h1 align="center">Splinter</h1>

<p align="center">
  <b>Windows için açık kaynaklı DPI engeli aşma aracı. Tek tuş, VPN yok, gecikme yok.</b><br>
  Rust ile yazıldı · MIT / Apache-2.0
</p>

<p align="center">
  <a href="https://github.com/furkanguclu/Splinter/actions/workflows/ci.yml"><img src="https://github.com/furkanguclu/Splinter/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/furkanguclu/Splinter/releases/latest"><img src="https://img.shields.io/github/v/release/furkanguclu/Splinter?color=22d3ee" alt="Son sürüm"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-a3e635" alt="Windows 10 | 11">
  <img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="Lisans">
</p>

<p align="center">
  <a href="README.md">English</a> · <b>Türkçe</b>
</p>

<p align="center">
  <img src="docs/images/app-tr.png" alt="Splinter uygulaması (Türkçe)" width="280">
  &nbsp;&nbsp;&nbsp;
  <img src="docs/images/app-en.png" alt="Splinter uygulaması (İngilizce)" width="280">
</p>

---

## Splinter ne işe yarar?

Birçok internet servis sağlayıcısı (İSS), siteleri **Derin Paket İnceleme (DPI)** ile engeller: sağlayıcının ağındaki cihaz bağlandığınız sitenin adını (ilk TLS paketindeki *SNI* alanını veya HTTP `Host` başlığını) okur ve listedeyse bağlantıyı sıfırlar. Çoğu zaman DNS yanıtları da zehirlenir.

Splinter bunu doğrudan kendi bilgisayarınızda çözer. Trafiğinizi başka bir sunucuya **yönlendirmez**: VPN veya proxy değildir. Yalnızca her web bağlantısının ilk paketini DPI cihazının okuyamayacağı şekilde böler ve DNS sorgularınızı şifreler. Trafiğiniz gerçek siteye doğrudan, tam hızınızda gider.

[GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI) ve [zapret](https://github.com/bol-van/zapret) projelerinden ilham alınarak **son derece basit** (arkada açık kalan siyah CMD penceresi yok, tek tuş) ve **oyun dostu** (oyun paketlerine hiç dokunulmaz, ping ve paket kaybı yapmaz) olacak şekilde sıfırdan Rust ile geliştirilmiştir.

## Özellikler

- **Tek tuş.** VPN istemcisi tarzında sade arayüz ve sistem tepsisi (tray) simgesi. Karmaşık parametreler yok.
- **Türkçe ve İngilizce, koyu ve açık tema.** Windows dilini otomatik algılar; sağ üstten istediğiniz an değiştirebilirsiniz.
- **Arka planda sessizce çalışır.** Pencereyi kapattığınızda Windows servisi bağlantıyı sürdürür. İsterseniz Windows açıldığında otomatik bağlanır ve oturum açtığınızda UAC uyarısı çıkarmadan simge durumunda sessizce başlar.
- **Kendi kendine yeniden bağlanır.** Paket motoru veya servis beklenmedik şekilde durursa otomatik olarak yeniden başlatılır.
- **Ağ değişimini algılar.** Wi-Fi'dan kabloya veya başka bir Wi-Fi ağına geçtiğinizde o ağ için kayıtlı profili kullanır ya da en uygun yöntemi otomatik bulur.
- **Sağlayıcınıza en uygun ayarı bulur.** *İnternet sağlayıcım için en iyi ayarı bul* düğmesi 20'den fazla yöntemi engelli siteler üzerinde test eder ve çalışan en hafif yöntemi kaydeder.
- **zapret tarzı teknikler ve zincir kurallar.** Çoklu bölme (`multisplit` / `multidisorder`), TLS kayıt bölme (`tlsrec`), sahte paket şaşırtma (`badseq`, `badsum`, `noack`), otomatik TTL (`autottl`), HTTP başlık hileleri ve site bazlı *chain* kuralları.
- **Şifreli, önbellekli ve yarışmalı DNS (DoH).** Sistem genelindeki tüm DNS sorguları HTTPS üzerinden (Cloudflare, Google, Quad9 — hangisi en hızlı yanıt verirse) çözülür ve TTL süresince RAM önbelleğinde tutulur.
- **Discord (ses kanalları dahil) ve IPv6 desteği.** QUIC v1/v2 (HTTP/3) ve Discord ses sunucusu IP keşif paketlerini de kapsar.
- **Oyunlar için %100 güvenli.** Varsayılan ayarlarda gelen (inbound) hiçbir paket yakalanmaz; oyunların UDP trafiği çekirdekten dışarı bile çıkmaz. Paket iş parçacığı yüksek öncelikte ve geniş sürücü kuyruğuyla çalışır; mermi gitmeme, ping artışı veya paket kaybı oluşturmaz.

## Kurulum

1. [**Releases** sayfasından](https://github.com/furkanguclu/Splinter/releases/latest) en güncel `splinter-x.y.z-windows-x64.zip` dosyasını indirin ve **tamamını bir klasöre çıkartın** (örneğin `C:\Program Files\Splinter`). `splinter.exe`, `WinDivert.dll` ve `WinDivert64.sys` aynı klasörde durmalıdır.
2. **`splinter.exe`** dosyasına çift tıklayın ve Yönetici iznini onaylayın (paket sürücüsünü yüklemek için gereklidir).
3. Ortadaki büyük düğmeye basın. Hepsi bu kadar.

Windows 10 veya 11 (64-bit) gerektirir. Bilgisayarınızda GoodbyeDPI çalışıyorsa uygulama bunu algılar ve tek tıkla durdurmanızı sağlar (iki DPI aracı aynı anda çalışamaz).

> **SmartScreen uyarısı:** Uygulama ücretli kod imzalama sertifikasına sahip olmadığı için Windows SmartScreen uyarısı çıkabilir; *Ek bilgi → Yine de çalıştır* diyerek geçebilir veya aşağıda anlatıldığı gibi kaynak koddan kendiniz derleyebilirsiniz.

## Kullanım

### Uygulama arayüzü

| | |
|---|---|
| **Büyük düğme** | Bağlan / bağlantıyı kes. |
| **TR / EN, güneş / ay** (sağ üst) | Arayüz dili ve açık / koyu tema. |
| **Windows açılınca bağlan** | Bilgisayar açıldığında Splinter servisini otomatik başlatır. |
| **Sessizce simge durumunda aç** | Oturum açtığınızda pencere ve UAC onayı göstermeden tepsi simgesini başlatır. |
| **Otomatik yeniden bağlan** | Motor beklenmedik şekilde durursa otomatik yeniden başlatır. |
| **Yeni ağda ayarı yeniden bul** | Daha önce bağlanmadığınız bir ağa geçince en iyi ayarı otomatik arar. |
| **İnternet sağlayıcım için en iyi ayarı bul** | Engelli siteleri test ederek İSS'niz için en iyi yöntemi bulur ve kaydeder. |
| **Kapatma (X) düğmesi** | Uygulamayı sistem tepsisine gizler. Tamamen çıkmak için tepsi simgesine sağ tıklayın. |

### Komut satırı (İleri düzey)

Aynı `splinter.exe` terminalden de kullanılabilir (`test` hariç Yönetici olarak):

```text
splinter                  uygulamayı açar (gui --tray: simge durumunda gizli başlatır)
splinter test [SİTELER]   hangi sitelerin açıldığını test eder (-6: IPv6 üzerinden)
splinter find             en iyi yöntemi bulur ve splinter.toml dosyasına kaydeder
splinter networks         kayıtlı ağ profillerini listeler (--forget: sıfırlar)
splinter install          Windows servisini kurar ve başlatır
splinter start | stop     servisi başlatır veya durdurur
splinter uninstall        servisi ve başlangıç görevini tamamen kaldırır
splinter run [SEÇENEKLER] konsol modunda Ctrl+C'ye kadar çalıştırır
splinter presets          hazır profilleri listeler
```

### Hazır profiller (Presets)

| Profil | Açıklama |
|---|---|
| `turkey` *(varsayılan)* | 2 bayt ters sıralı bölme, TTL 5 sahte paket (TCP, QUIC, Discord ses), DoH + Yandex `77.88.8.8:1253` yedekli |
| `turkey-nofake` | `turkey` profilinin sahte paketsiz hali |
| `turkey-plaindns` | Klasik GoodbyeDPI-Turkey kurulumu (DoH yerine `77.88.8.8:1253` DNS yönlendirmesi) |
| `multidisorder` | 1. bayttan ve alan adının ortasından bölme, sondan başa gönderim, sahte paketsiz |
| `fake-badseq` | 2 bayt ters bölme + yanlış sıra numaralı (`badseq`) sahte paket (TTL ayarı gerektirmez) |
| `autottl` | Sunucuya olan hop sayısını öğrenip sahte paket TTL değerini otomatik seçer |
| `chain` | Çoğu site için `turkey`, Discord ve Roblox için daha güçlü çoklu bölme + sahte paket zinciri |
| `tlsrec` | TLS ClientHello kaydını alan adının ortasından iki geçerli TLS kaydına böler + DoH |
| `dns-only` | Yalnızca şifreli DNS (TCP paketlerine dokunmaz) |

## Oyunlar ve Anti-Cheat

Varsayılan ayarlarda Splinter sürücü filtresi doğrudan `outbound` (yalnızca giden) ile başlar: **gelen hiçbir paket çekirdekten kopyalanmaz**. Sadece giden web bağlantılarının ilk paketi (TCP 80/443), DNS sorguları (UDP 53), ilk QUIC paketi (UDP 443) ve Discord'un 50000+ portlarındaki 74 baytlık ses keşif paketi incelenir. Oyunların tüm TCP/UDP paketleri doğrudan Windows çekirdeğinde kalır.

Splinter de GoodbyeDPI ve zapret gibi imzalı WinDivert sürücüsünü kullanır. **Bazı anti-cheat sistemleri paket sürücüsü yüklüyken çalışmayı reddedebilir.** Böyle bir oyun uyarı verirse oyuna girmeden önce tepsi simgesinden Splinter'ı kapatmanız yeterlidir.

## Kaynak koddan derleme

Gereksinim: [Rust](https://rustup.rs) 1.95 veya üzeri (Windows'ta Visual Studio C++ Build Tools ile birlikte).

```bat
git clone https://github.com/furkanguclu/Splinter.git
cd Splinter
cargo build --release
```

Ardından [WinDivert 2.2.2](https://github.com/basil00/WinDivert/releases/tag/v2.2.2) arşivinin `x64` klasöründeki `WinDivert.dll` ve `WinDivert64.sys` dosyalarını `target\release\splinter.exe` yanına koyun.

## Kaldırma

Uygulamadan bağlantıyı kapatın ve Yönetici olarak `splinter uninstall` komutunu çalıştırın, ardından klasörü silin. Başka bir program kullanmadığında WinDivert sürücüsü kendiliğinden bellekten kalkar.

## Lisans ve Teşekkür

Splinter, tercihinize bağlı olarak **MIT OR Apache-2.0** çift lisansıyla sunulmaktadır: [LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE). WinDivert, basil00 tarafından LGPL-3.0 / GPL-2.0 altında geliştirilen ayrı bir projedir ve sürümlerde değiştirilmeden dağıtılır ([THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).

Fikirleri için [GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI) (ValdikSS), [GoodbyeDPI-Turkey](https://github.com/cagritaskn/GoodbyeDPI-Turkey) (cagritaskn), [zapret](https://github.com/bol-van/zapret) (bol-van) ve [SpoofDPI](https://github.com/xvzc/SpoofDPI) (xvzc) geliştiricilerine teşekkürler.
