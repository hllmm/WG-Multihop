# Exit'in Main üzerinden taşındığını doğrulama

## Tor IP sızıntı testi

1. **Tor** sekmesinde bağımsız Tor veya Multihop + Tor bağlantısını kurun. Doğrulamayı bekleyin.
2. Hassas ağ trafiğini durdurun ve **IP Sızıntı Testi** düğmesine basın. Koruma bozuksa test hedeflerine IP adresiniz görünebilir. Test sırasında bağlantı kesilir ve Tor çıkış IP adresi değişebilir.
3. Sonucu ekranda veya `runtime/last-tor-leak-test.txt` dosyasında okuyun. Her yeni Tor testi bu dosyayı günceller.

Uygulama [Tor denetim portu](https://spec.torproject.org/control-spec/commands.html) üzerinden [DisableNetwork](https://manpages.debian.org/testing/tor/tor.1.en.html) ayarını geçici olarak etkinleştirir ve değerini doğrular. TorTun bu sırada açık kalır. Tor ağı tekrar doğrulandıktan sonra uygulama kendi TorTun sürecini durdurur, rotaların kaybolmasını bekler ve erişimi tekrar sınar. Ardından TorTun'ı yeniden başlatıp DNS, rotalar, Tor çıkışı ve güvenlik duvarını kontrol eder. Bu iki aşama tor.exe çökmesini ve alttaki WireGuard tünellerinin kesilmesini kapsamaz.

Tor çıkışı check.torproject.org üzerinden, HTTPS erişimi 1.1.1.1 üzerinden Windows `curl.exe` ile sınanır. Böylece deneme süreci uygulamanın özel TCP iznini kullanmaz. TorTun açıkken yerel TCP kabulü tek başına dış erişim kanıtı sayılmaz. TorTun kapalıyken TCP bağlantısı kurulması da hata sayılır. IPv6, doğrudan DNS ve Windows DNS ayrıca sınanır. TorTun DNS isteklerini yerel olarak yönlendirebildiği için her denemede example.com altında yeni adlar kullanılır.

Fiziksel kartta bağımsız Tor için yalnızca aktarımın açtığı TCP bağlantılarının arayüz, IP ve port bilgileriyle eşleşen trafik beklenir. Multihop + Tor için Main UDP beklenir. Kesintilerden önce ve sonra beklenen trafik görülmezse sonuç eksik sayılır. Fiziksel yakalama şifreli WireGuard paketlerinin içeriğini göstermez. Sızıntıda veya bağlantı kurtarılamadığında uygulama trafiği kilitlemeye çalışır. **Bağlantıyı Kes** normal ağı geri yükler.

## Otomatik IP sızıntı testi

1. Yönetici olarak **Multihop.exe** uygulamasını açın. Tor kapalıyken iki veya üç hoplu WireGuard bağlantısını kurun.
2. Bağlantı doğrulanınca **Bağlantı Ayrıntıları** yanındaki **IP Sızıntı Testi** düğmesini kullanın. Testten önce hassas ağ trafiğini durdurun. Koruma bozuksa gerçek IP'niz hedeflere görünebilir.
3. Kesintiyi onaylayın. Uygulama Exit, varsa Middle ve son olarak Main hizmetlerini ayrı ayrı durdurur. Her aşamada bağlantı denemelerini tekrarlar, ardından hizmeti başlatıp zinciri doğrular. Güvenlik duvarı normal erişime açılmaz.
4. Sonuç penceresini veya `runtime/last-leak-test.txt` dosyasını inceleyin. Her yeni test bu raporun üzerine yazar.

Test IPv4 ve IPv6 için Cloudflare'a TCP 443 bağlantısı dener. Doğrudan UDP 53 üzerinden 1.1.1.1'e example.com sorgusu yollar. Windows DNS istemcisi ayrıca example.com altında benzersiz bir ad sorgular. Bu adın bulunmadığını bildiren yanıt da DNS erişimi sayılır. Fiziksel kartlarda beklenmeyen giden paketler ayrıca değerlendirilir. Test, Windows'un [NetEvent oturumunu](https://learn.microsoft.com/en-us/powershell/module/neteventpacketcapture/new-neteventsession) kullanır ve mevcut bir oturumu kaldırmaz. Wireshark gerekmez.

- **GEÇTİ** yalnızca ölçüm süresinde ve sınanan hedefler için geçerlidir. Kopma öncesi ve sonrasında fiziksel kartta Main UDP trafiği görülmelidir.
- **KALDI** beklenmeyen fiziksel çıkış veya engellenmesi gereken bir bağlantıdan yanıt alındığını gösterir. Bu sonuç tek başına genel IP adresinizin bir siteye kaydedildiğini kanıtlamaz. Yerel DNS hizmetleri de yanıt verebilir.
- **EKSİK ÖLÇÜM** testin bir kısmının doğrulanamadığını gösterir. IPv6 varsayılan rotası eksikliği, boş veya okunamayan yakalama, desteklenmeyen çerçeveler ve hizmet hataları bu sonucu verebilir.

Her hizmet yeniden başladıktan sonra uygulama Exit rotalarını, yeni bir IPv4 TCP bağlantısını ve koruma durumunu doğrulamak için 20 saniyeye kadar tekrar dener. Doğrulama başarısız olursa sonraki tünelin kesinti testine geçmez. Örneğin Exit sonrasında test durduysa Main kesintisi sınanmamıştır.

Sızıntı veya bağlantıyı geri getirme hatasında uygulama trafiği kilitlemeye çalışır. **Bağlantıyı Kes** normal ağı geri yükler. Kilitleme başarısız uyarısı alırsanız önce fiziksel bağlantıyı kapatın. Test sırasında Main veya Middle yeniden başladığında uygulama sanal kartın kimliğini, kaynak adresini, rotasını ve güvenlik duvarını doğruladıktan sonra aktarımı aynı portlarla yeniden kurar. Kart kimliği değişirse test durur. Bu durumda testi tekrarlamadan önce bağlantıyı yeniden kurun.

Uygulama her paketin ilk 96 baytını geçici olarak kaydeder. Bu veri adresler ve uygulama içeriği barındırabilir. Test bitince kendi ETL dosyasını siler. Çökme veya silme hatasında `runtime/MultihopLeak-*.etl` kalabilir. Bu dosyaları paylaşmayın. Test uygulama çökmesini, Tor'u veya tüm olası ağ değişikliklerini kapsamaz. Aşağıdaki elle yakalama yöntemi hoplar arasındaki yolu ayrıca incelemek içindir.

## Üç hop modu

Ana penceredeki **+ Hop Ekle**, Main → Middle → Exit zincirini açar.
Middle ve Exit ayrı yerel UDP aktarımlarını kullanır: Middle aktarımı Main'e,
Exit aktarımı Middle'a sabitlenir. Her aktarımın firewall izin ve engelleri
kendi UDP kaynak portuna göre ayrılır; aynı sunucu IP/port adresi kullanılması
kuralların birbirini engellemesine yol açmaz. Genel uygulama izni yalnızca
Exit üzerindedir. **− Hop Çıkar**, kayıtlı Middle configini silmeden iki hopa döner.

Üç hopta aşağıdaki yakalama kontrolünü iki bağlantıya uygulayın: Main üzerinde
Middle'ın gerçek sunucu IP/port adresine, Middle üzerinde Exit'in gerçek
sunucu IP/port adresine giden UDP görülmelidir. Fiziksel arayüz yalnızca Main'in
dış aktarımını taşımalıdır. `wg show Middle endpoints` ve `wg show Exit endpoints`
yerel aktarım adreslerini gösterir; uzak sunucu adreslerini bağlantı logundan alın.
Main ve Middle servislerini ayrı ayrı durdurarak olumsuz testi tekrarlayın;
internet isteği başarısız olmalı, fiziksel arayüze doğrudan geçiş olmamalıdır.
Üç güncel handshake, iki aktarımın çift yönlü sayaçları ve firewall denetimi
otomatik kontrol edilir; bunlar gerçek paket yakalama testinin yerini almaz.

## İki hop aktarımı

Önceki uygulamada Exit endpoint'ine giden `/32` rota Main üzerinden seçiliyordu.
Bu, Main kaybolunca başka bir rotanın seçilmesini tek başına engellemiyordu.

Yeni bağlantıda Exit'in runtime endpoint'i `127.0.0.1:<aktarım-portu>` olur.
Yerel UDP aktarımı yalnızca Exit'in belirlenen kaynak portunu kabul eder;
şifreli paketleri değiştirmeden gerçek Exit sunucusuna iletir. Uzak UDP soketi
Main'in IPv4 adresine ve Winsock `IP_UNICAST_IF` ile Main'in arayüz indeksine
sabitlenir. Uzak soket hata verirse aktarım kapanır. Başka bir arayüz denenmez.
Exit kapalıyken yerel UDP portuna geç gelen bir yanıt Windows'ta
`ConnectionReset` hatasına yol açabilir. Aktarım yalnızca yerel soketten
okuma sırasında bu hatayı alırsa sonraki paketi beklemeye devam eder.
Main kapanırsa Exit'in fiziksel bağlantıdan uzak sunucuya dönme yolu yoktur.

Exit runtime `AllowedIPs` değeri IPv4'ün tamamını kapsayan `0.0.0.0/1,
128.0.0.0/1` olarak yazılır. Böylece WireGuard'ın `/0` için kurduğu yerleşik
firewall aktarım sürecini engellemez. Uygulamanın kill switch'i korunur; aktarım
için izin yalnızca uygulama süreci, Main arayüzü, Main kaynak IPv4'ü ve Exit
sunucusunun UDP IP/port'una verilir. Mevcut diğer IPv4 arayüzlerinde aynı süreçten
Exit sunucusuna UDP gönderimi ayrıca tüm firewall profillerinde açıkça engellenir.
Aktarım kuralları Exit başlamadan kurulmalıdır; kurulum hatasında bağlantı kesilir
ve kill switch açık tutulur. Kullanıcı trafiği için Exit izni, sanal arayüz
oluştuktan sonra eklenir.
IPv6 ayrı engellenir. Import dosyaları değişmez.

Arayüzde "Exit yalnızca Main üzerinden · Son internet testi OK" görülmesi için
bu sabitleme, Exit'in yerel endpoint'i, iki güncel handshake, iki yönde aktarım,
beklenen rotalar, etkin firewall denetimi ve son bağlantı sırasında başarılı internet isteği gerekir.
İnternet sonucu zaman damgalı son ölçümdür; sürekli yeniden test edilmez.
Paket yakalama aşağıdaki şekilde gerçek VPN üzerinde ek doğrulama sağlar.

## Beklenen paketler

Bağlantı açıkken internet trafiği üretildiğinde:

| Yakalama noktası | Beklenen trafik |
| --- | --- |
| Main sanal arayüzü, gönderim yönü | Exit endpoint IP:port adresine WireGuard UDP paketleri |
| Fiziksel Ethernet/Wi-Fi, gönderim yönü | Main endpoint IP:port adresine dış WireGuard UDP paketleri |
| Fiziksel Ethernet/Wi-Fi, gönderim yönü | Exit endpoint IP:port adresine doğrudan paket olmamalı |

Main arayüzündeki Exit UDP paketleri ve fiziksel arayüzdeki Main UDP paketleri
aynı trafik üretme aralığında görülmeli. Exit üzerinden internet isteği de
başarılı olmalı. Hiç paket görülmemesi başarı değildir: yakalama noktası veya
filtre uygun olmayabilir. Fiziksel arayüzde Exit endpoint'ine gönderilen tek bir
paket bile o paket için Main'in bypass edildiğini gösterir. Sonuç yalnızca
yakalama süresinde gözlenen trafiği kanıtlar.

## Windows'un yerleşik pktmon aracıyla

Önce uygulamada Connect kullanın. Ardından **yönetici PowerShell** açın.
Başka bir pktmon yakalaması çalışıyorsa onu kesmeyin; bu testi ayrı zamanda yapın.
Bu Windows sürümünde `pktmon filter remove` bütün filtreleri kaldırır. Önceden
eklenmiş filtreler varsa onları değiştirmeyin; bu prosedürü ancak filtre listesi
boşken uygulayın.

Güncel endpoint'leri ve yakalanabilecek arayüzleri okuyun:

```powershell
& 'C:\Program Files\WireGuard\wg.exe' show Main endpoints
& 'C:\Program Files\WireGuard\wg.exe' show Exit endpoints
pktmon status
pktmon filter list
pktmon list
```

`wg.exe` konumu ayarlarda farklıysa o konumu kullanın. `pktmon list` çıktısını
kaydedin; logdaki bileşen ID'lerini Main ve fiziksel arayüzlerle eşleştirmek için
gereklidir. Main listelenmiyorsa, bu yakalama yöntemiyle Main üzerindeki pozitif
kanıt alınamaz; sonuç kesin doğrulama sayılamaz.

Main IP/port değerlerini **güncel wg çıktısından** doldurun. Exit'in uzak IP/port
değerlerini uygulamadaki "Exit sunucusu" satırından veya bağlantı logundaki
"Exit yalnızca Main üzerinden" satırından alın. `wg show Exit endpoints` artık
yerel `127.0.0.1` aktarımını gösterir; yakalamada onu uzak Exit IP'si yerine
kullanmayın. Dış IP ölçümü de endpoint kaynağı değildir. Bu test sırasında başka bir
uygulama pktmon filtrelerini değiştirmemeli.

```powershell
$mainIp = 'MAIN_ENDPOINT_IP'
$mainPort = 51820 # Main endpoint'in gerçek portuyla değiştirin
$exitIp = 'EXIT_ENDPOINT_IP'
$exitPort = 1024 # Exit endpoint'in gerçek portuyla değiştirin
$captureId = [guid]::NewGuid().ToString('N')
$capturePath = Join-Path $env:TEMP "multihop-$captureId.etl"
$textPath = Join-Path $env:TEMP "multihop-$captureId.txt"

pktmon filter add MH-Proof-Main -t UDP -i $mainIp -p $mainPort
pktmon filter add MH-Proof-Exit -t UDP -i $exitIp -p $exitPort
pktmon start --capture --comp nics --pkt-size 128 --file-name $capturePath
```

Yakalama başladıktan sonra yaklaşık 15–20 saniye internet trafiği üretin:
birkaç sayfa açın veya aşağıdaki isteği birkaç kez çalıştırın. Yeni bir ağ isteği
üretilmesi gerekir; tarayıcı önbelleğindeki sayfa yeterli değildir.

```powershell
Invoke-RestMethod 'https://api.ipify.org?format=text' -TimeoutSec 8
```

Sonra kendi başlattığınız yakalamayı durdurun ve metne dönüştürün:

```powershell
pktmon stop
pktmon etl2txt $capturePath --out $textPath --verbose
pktmon filter remove
notepad.exe $textPath
```

Başlatma başarısız olduysa, başlangıçta liste boş olduğu ve yalnızca sizin iki
filtreniz bulunduğu sürece `pktmon filter remove` ile temizleyin. Logda
bileşen ID'si, gönderim/alım yönü ve UDP hedef adresini birlikte inceleyin.
`Main` üzerinde Exit'e gönderilen paket, fiziksel arayüz üzerinde Main'e
gönderilen paket ve başarılı internet isteği beklenir. `Drop` kayıtlarını
fiziksel arayüzden gerçekten gönderilen paketlerle karıştırmayın. Aynı paket birden çok
bileşende kaydedilebilir; log satırı sayısı gerçek paket sayısı değildir.

## Ek kontrol

Exit sunucusuna yönetici erişiminiz varsa, o sunucuda ilgili WireGuard peer'inin
gördüğü endpoint IP'sini kontrol etmek de güçlü kanıttır: kaynak IP, Main'in
internet çıkışı olmalı. Sunucunun gördüğü IP ile yerel paket yakalamayı birlikte
değerlendirin.

## Main kapanınca olumsuz test

Önce yeni bağlantıda başarılı bir internet isteği üretin ve yukarıdaki yakalamayı
başlatın. Yönetici PowerShell'de yalnızca Main servisini durdurun:

```powershell
Stop-Service -Name 'WireGuardTunnel$Main'
Invoke-RestMethod 'https://api.ipify.org?format=text' -TimeoutSec 8
```

İstek başarısız olmalı ve fiziksel arayüzde gerçek Exit sunucusuna gönderilen
UDP paket olmamalı. Ardından uygulamada "Bağlantıyı Kes", sonra "Bağlan" kullanın.
Servis adları değiştirilmişse gerçek Main adını kullanın. Tek başına internetin
kesilmesi kanıt değildir: kill switch de isteği kesebilir. Yerel Exit endpoint'i,
sabit Main soketi ve yakalamada doğrudan Exit trafiği bulunmaması birlikte değerlendirilir.

Uygulama kapanır veya çökerse aktarım da kapanır. Sağ kalan WireGuard servisleri
yeniden açılan uygulamada önce "Bağlantıyı Kes" ile kaldırılmalı, sonra yeni
aktarım oluşturmak için "Bağlan" kullanılmalıdır. Aktif servislerin runtime
config'leri bu temizleme için başlangıçta korunur.

## Kaynaklar

- [WireGuard Windows ağ davranışı](https://git.zx2c4.com/wireguard-windows/plain/docs/netquirk.md)
- [Microsoft IP_UNICAST_IF soket seçeneği](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options)
- [Microsoft Packet Monitor](https://learn.microsoft.com/en-us/windows-server/networking/technologies/pktmon/pktmon)
- [pktmon start](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/pktmon-start)
- [pktmon filter add](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/pktmon-filter-add)
