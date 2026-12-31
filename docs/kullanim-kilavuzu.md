# ServerPerimeter kullanım kılavuzu

Bu kılavuz paneli kullanan kişi içindir: her gün bakan, saldırıya yanıt veren ve iş arkadaşlarına erişim açan kişi. Paneli
kurmak için [install.md](install.md) belgesine bakın (İngilizce). Bu kılavuzun İngilizcesi [user-guide.md](user-guide.md)
dosyasındadır.

**Kalın** yazılar, ekranda Türkçe arayüzde göreceğiniz adlardır. Yöneticiniz ürün adını değiştirdiyse ServerPerimeter yerine o adı
görürsünüz.

## İçindekiler

1. [İlk gün](#1-ilk-gün)
2. [Saldırıya yanıt vermek](#2-saldırıya-yanıt-vermek)
3. [Siteler](#3-siteler)
4. [Hesaplar](#4-hesaplar)
5. [API anahtarları ve yapay zekâ ajanları](#5-api-anahtarları-ve-yapay-zekâ-ajanları)
6. [Uyarılar ve günlük özet](#6-uyarılar-ve-günlük-özet)
7. [Yedekleme ve geri yükleme](#7-yedekleme-ve-geri-yükleme)
8. [Denetim kaydı ve geri alma](#8-denetim-kaydı-ve-geri-alma)
9. [Dil, saat dilimi ve ürün adı](#9-dil-saat-dilimi-ve-ürün-adı)
10. [Eklentiler](#10-eklentiler)
11. [Gelişmiş ekranlar](#11-gelişmiş-ekranlar)
12. [Sorun giderme](#12-sorun-giderme)
13. [Sözlük](#13-sözlük)
14. [Lisans](#14-lisans)

## 1. İlk gün

### Giriş yapın

1. `https://<sunucu>:6969/` adresini açın. Sizin sunucunuzda port farklı olabilir.
2. Panel kendinden imzalı sertifika kullanıyorsa tarayıcı uyarı gösterir. Yöneticiniz kurulum sayfasından başka bir sertifika
   tanımlayabilir.
3. Kullanıcı adınızı ve parolanızı yazın. İlk yöneticinin parolasını kurulum betiği bir kez yazdırır.
4. İki adımlı doğrulamayı açtıysanız telefonunuzdaki kodu da yazın. Kod alanı, bir kullanıcı bile doğrulamayı açtığında herkese
   görünür; siz açmadıysanız boş bırakın.

Oturum 30 gün ya da siz çıkana kadar sürer. İlk girişten sonra parolanızı değiştirin ve iki adımlı doğrulamayı açın; bkz.
[Hesaplar](#4-hesaplar).

### Kurulumu denetleyin (yönetici)

Kurulum sayfası, panelin HAProxy'ye ulaşıp ulaşamadığını denetler. **Ayarlar → Genel → Kurulum denetimini aç** düğmesine basın
ya da `/setup` adresine gidin.

| Adım | Ne yaparsınız |
|---|---|
| **Ortam denetimi** | HAProxy soketi, günlük dosyası, harita dizini, sertifika ve portların çalışıp çalışmadığını görürsünüz. **Değiştir** yolu düzenler, **Denetle** dener. Kaydedilen yollar yeniden başlatınca geçerli olur; komutu sayfa gösterir |
| **Uyarılar** | Telegram bot jetonunu ve sohbet kimliğini girersiniz. İsteğe bağlıdır |
| **Dil ve saat** | Dili, saat dilimini ve ürün adını seçersiniz |
| **Eklentiler** | İstediğiniz sunucu izleme ekranlarını seçersiniz |

Başarısız denetimlerle de devam edebilirsiniz, ama ilgili ekranlar çalışmaz.

### Durum ekranı

**Durum**, basit modun ilk ekranıdır. En üstteki cümle özettir: **Her şey yolunda** ya da dikkat isteyen konuların sayısı.
**Dikkat isteyenler** listesi bunların ne olduğunu yazar:

- genel mod normal değildir,
- bir site sorunludur,
- bir site her zamankinden çok daha fazla istek alıyordur (yönetici katsayıyı değiştirmediyse 3 katı),
- bekleyen kural önerileri vardır,
- bütün isteklerin %1'i ya da daha fazlası sunucu hatasıyla bitiyordur.

**bak** düğmesi ilgili ekranı açar. Ekranın kalanında şunlar vardır:

| Bölüm | Anlamı |
|---|---|
| **İstek**, **Engellenen**, **Doğrulama istenen**, **Sunucu hatası**, **Yanıt süresi** | Üst çubukta seçtiğiniz zaman penceresinin sayıları: 1, 5, 15, 30 ya da 60 dakika |
| **Gelen isteklere ne oldu** | Kaçı geçti, kaçından doğrulama istendi, kaçı engellendi |
| **Bugün ve dün** | Gece yarısından şu ana kadar, dünün aynı saatleriyle |
| **Son 24 saatte yapılanlar** | Kişilerin yaptığı kural, izin ve mod değişiklikleri; en çok 20 kayıt. **Geri al**, mümkün olan yerde kaydı geri alır |

### Karar şeridi

Üst çubuğun altındaki şerit canlıdır. Her çubuk bir saniyedir, yüksekliği istek sayısıdır.

| Renk | Anlamı |
|---|---|
| Mavi | Geçti |
| Kırmızı | Engellendi |
| Sarı | Doğrulama istendi |
| Pembe | Sunucu hatası |

Sayılarını görmek için bir çubuğun üzerine gelin.

### Basit ve gelişmiş mod

Menünün altındaki **Basit** / **Gelişmiş** anahtarını kullanın.

| | Basit | Gelişmiş |
|---|---|---|
| Ekranlar | **Durum**, **Saldırılar**, **Engellenenler ve izinliler**, **Siteler**, **Ayarlar** | 6 grupta 23 ekran; bkz. [Gelişmiş ekranlar](#11-gelişmiş-ekranlar) |
| Ne için | Günlük denetim ve kararlar | İnceleme ve ayrıntılı kurallar |
| Kural eklerken | Önce etkisi gösterilir (lisansla) | Birçok ekranda önizleme vardır (lisansla), **Hızlı ban** önizleme göstermez |

Yeni kullanıcı basit modla başlar. Seçim, tarayıcıda kullanıcı başına saklanır; başka bir tarayıcı öteki modla açılabilir.

Menüdeki **Ara ya da komut** (Ctrl K) ekranları adıyla bulur. Oraya bir IP adresi yazarsanız profilini açabilirsiniz.

### Tanıtım turu

**Durum** ekranını basit modda ilk açışınızda kısa bir tur panelin beş yerini gösterir. **Atla** ya da Esc turu kapatır.
**Durum** ekranının altındaki **Tanıtım turunu yeniden göster** düğmesi turu yeniden başlatır.

## 2. Saldırıya yanıt vermek

### Önerilen kuralı uygulayın

1. **Saldırılar** ekranını açın. **Önerilen kurallar** son 60 dakikadan çıkarılır. Siz onaylamadan hiçbiri uygulanmaz.
2. Gerekçeyi ve sayıları okuyun, sonra **Uygula** düğmesine basın.
3. **Bu kural eklensin mi?** penceresi kuralın ne yapacağını, kimi etkilediğini, hangi sitelerde geçerli olduğunu ve ne kadar
   süreceğini gösterir. Altında, son 60 dakikanın isteklerine göre etkisi yazar.
4. İki şeye bakın: **doğrulanmış arama botu da etkilenir** yazıyor mu; siteler ve istek sayısı beklediğiniz gibi mi?
5. Kuralı eklemek için **Engelle** ya da **Doğrulama iste**, vazgeçmek için **Vazgeç** düğmesine basın.
6. Yanlış yaptıysanız çıkan bildirimdeki **Geri al** düğmesine basın. Bildirim 10 saniye kalır. Sonrasında **Durum**
   ekranındaki **Son 24 saatte yapılanlar** listesini kullanın.

Önizleme geleceği değil geçmişi anlatır. Etkisinin ölçülemediği yazıyorsa kuralı yine de ekleyebilirsiniz, ama kaç isteği
etkileyeceği bilinmez.

### Tek bir adres için karar verin

1. **Saldırılar → Şüpheli adresler** listesinde adresin yanındaki **Ne yapayım?** düğmesine basın. Ya da **Engellenenler ve
   izinliler → Bir adresi sorun** alanına adresi yazın.
2. Adresin kime ait olduğunu, son 60 dakikada ne yaptığını ve **Bot benzerliği** puanını okuyun: 0 insan gibi, 100 bot gibi.
3. **Öneri** panelin tavsiyesidir. Başka bir karar seçebilirsiniz.
4. **İzin ver**, **Doğrulama iste** ya da **Engelle** düğmesine basın. Yukarıdaki önizleme burada da çıkar. **Engelle** ve
   **Doğrulama iste** için süreyi seçebilirsiniz.

**Şüpheli adresler**, puanı 60 ve üstü olan en çok 30 adresi gösterir. Korumalı olduğu yazan adres engellenemez: sunucunun kendi
adresleri, özel ağlar ve Cloudflare her zaman korumalıdır.

### Üç kararın anlamı

| Karar | Ziyaretçi ne görür | Ne zaman kullanılır |
|---|---|---|
| **Engelle** | Kurala uyan her istekte 403 hatası | Eminseniz |
| **Doğrulama iste** | Kısa bir tarayıcı sınaması. Gerçek tarayıcı kendiliğinden geçer; basit botlar geçemez. Yönetici süreyi değiştirmediyse geçen ziyaretçiye 24 saat boyunca yeniden sorulmaz | Emin değilseniz ya da aynı ağı gerçek kişiler de kullanıyor olabilirse |
| **İzin ver** | Hiçbir şey. Adrese engel, sınama ya da hız sınırı uygulanmaz | Ofisiniz, iş ortağınız ya da bir izleme hizmetiyse |

Engeller sınamadan önce gelir: engelli adres sınamayı hiç görmez. **Herkesi engelle** açıkken **İzin ver** işe yaramaz. Bu
pencereden izin verilen adres, biri kaldırana kadar izinli kalır.

Kural seçtiğiniz süre boyunca kalır. "7 gün boyunca istek gelmezse kendiliğinden kalkar" seçeneğinde süre, kural her istek
durdurduğunda yeniden başlar; denemeyi sürdüren saldırgan engelli kalır.

### Doğrulanmış arama botları

Arama botu tarayıcı sınamasını geçemez; onun için **Doğrulama iste** engel gibi çalışır. Önizleme doğrulanmış arama botlarının
etkilendiğini söylüyorsa arama motorları o sayfaları okuyamayabilir. Bunu göze almıyorsanız kuralı uygulamayın. Varsayılan karar
sırasında doğrulanmış Google tarayıcıları engel kurallarından önce geçer. Öteki arama motorları, bir operatör gelişmiş **Botlar**
ekranında **İzin ver** seçmedikçe geçmez.

### Kuralı kaldırın

1. **Engellenenler ve izinliler** ekranını açın. **Etkin kurallar** hepsini listeler; süzgeç adres, not ve sitede arar.
2. **Kaldır** düğmesine basıp onaylayın.

"otomatik" yazan kayıtları panel kendisi eklemiştir, örneğin bir tuzak adres nedeniyle. Ekranın adına karşın izinli adresler bu
listede yoktur. Onları görmek ya da kaldırmak için gelişmiş **İzin listesi** ekranını kullanın.

### Genel mod

Üst çubuktaki düğme geçerli genel modu gösterir. Yalnız yönetici değiştirebilir.

| Mod | Etkisi |
|---|---|
| **Normal** | Kurallar uygulanır |
| **Herkese izin** | Hiçbir kural uygulanmaz, herkes geçer. Panelin gerçek ziyaretçileri engelleyip engellemediğini anlamak için kısa süre kullanın |
| **Herkesi engelle** | Bütün siteler, listedeki adresler dışında herkese 403 verir; arama motorları da buna dahildir. Kullandığınız adres listeye kendiliğinden eklenir |

Mod yeniden normal olana kadar ekranda bir uyarı şeridi durur. Dönmek için **Normal** seçin; mod için **Geri al** çalışmaz.

## 3. Siteler

**Siteler**, son 5 dakikada istek alan her site için bir kart gösterir. Sorunlu siteler önce gelir. `www.example.com` ile
`example.com` tek site sayılır.

Son 5 dakikada aşağıdakilerden biri olursa site **sorun var** diye işaretlenir:

- isteklerinin en az %2'si ve en az 3 tanesi sunucu hatasıyla bitmiştir,
- 100 isteğin 95'i 2 saniye içinde yanıtlanmamıştır (en az 10 istek varsa ölçülür),
- LiteSpeed PHP kullanan sunucularda PHP süreçleri takılmıştır ya da sayıları 30'a ulaşmıştır.

Nedeni kartta yazar. **Ayrıntılar** sitenin sayfasını açar:

| Bölüm | İçerik |
|---|---|
| **Son 24 saat** | Saat başına istek ve bunların engellenen kısmı |
| **Neden engellendi** | En sık görülen beş neden |
| **Önerilen kurallar** | Yalnız bu siteye ait öneriler, **Uygula** düğmesiyle |
| **Bu siteye özel kurallar** | **Kaldır** düğmesiyle. Altındaki satır, bütün siteler için geçerli kaç kuralın burada da uygulandığını yazar |

"en fazla" yazan sayı üst sınırdır: panel kesin engelleme sayısını yalnız en çok engellenen 30 alan adı için tutar.

Panel site listesini cPanel'den alır. cPanel olmayan sunucuda **Ayarlar → Genel → Siteler** bölümüne yazılan alan adlarını
kullanır. O liste boşsa aynı sunucudaki web sunucusunun (Apache, nginx, OpenLiteSpeed ya da LiteSpeed) sanal konaklarını okur.
Onlar da yoksa siteleri trafikten bulur: bir alan adı, son 7 günde en az 3 ayrı saatte ya da en az 50 kez başarılı yanıt alınca
site sayılır. Ekranda son 5 dakikada istek alan siteler görünür.

cPanel yoksa hesaplar bilinmez, hesap başına kaynak kullanımı gösterilmez. WordPress algılama ve IndexNow anahtarı yazma, yalnız
klasörü web sunucusunun yapılandırmasından okunan sitelerde çalışır.

## 4. Hesaplar

Yönetici hesapları **Ayarlar → Kullanıcılar** bölümünden yönetir. Herkes kendi hesabını **Ayarlar → Hesabım** bölümünden yönetir.

### Roller

| | İzleyici | Operatör | Yönetici |
|---|---|---|---|
| Trafiği, saldırıları, kuralları ve denetim kaydını görür | evet | evet | evet |
| Bir kuralın etkisini önceden görür | evet | evet | evet |
| Kendi parolasını, iki adımlı doğrulamasını ve oturumlarını değiştirir | evet | evet | evet |
| Kural ve izin ekler, kaldırır; kural değişikliklerini geri alır | hayır | evet | evet |
| IP notu ve vaka yazar, adres izler, deneme uyarısı gönderir | hayır | evet | evet |
| Ülke, bot, ters DNS, User-Agent ve URL koruma kurallarını ve karar sırasını değiştirir | hayır | evet | evet |
| Ayar değişikliğini geri alır | hayır | hayır | evet |
| Genel modu değiştirir | hayır | hayır | evet |
| Hız sınırını, doğrulama ayarlarını, tehdit listelerini, otomatik savunmayı ve AbuseIPDB ayarlarını değiştirir | hayır | hayır | evet |
| Süreç sonlandırır, servis yeniden başlatır, MySQL sorgusu durdurur | hayır | hayır | evet |
| Kullanıcılar, API anahtarları, uyarılar, panel erişimi, eklentiler, yapay zekâ ajanları, yedekleme, kurulum sayfası | hayır | hayır | evet |

Operatör karar sırasını bütün siteler için değiştirebilir; kaydetmek HAProxy'yi yeniden yükler. Bu rolü yalnız bu konuda
güvendiğiniz kişilere verin. Bazı gelişmiş ekranlar rolünüzün izin vermediği düğmeleri de gösterir; panel o zaman "Bu işlem için
yetkiniz yok." yanıtını verir.

### Kullanıcı ekleyin ya da değiştirin (yönetici)

1. **Ayarlar → Kullanıcılar** bölümünü açıp **Kullanıcı ekle** düğmesine basın.
2. Kullanıcı adını (2–32 karakter: harf, rakam, nokta, tire, alt çizgi), rolü ve en az 10 karakterlik parolayı girin.
3. Kullanıcıyı belirli sitelerle sınırlamak için **Siteler** alanına bunları yazın. Bütün siteler için boş bırakın.
4. **Kaydet** düğmesine basın.

**Düzenle** rolü, siteleri ya da parolayı değiştirir. **Girişi kapat**, hesabı silmeden kapatır ve oturumlarını sonlandırır. Bütün
siteleri gören son yönetici silinemez, kapatılamaz ve rolü düşürülemez.

### Bazı sitelerle sınırlı hesaplar

**Siteler** alanında bir ya da daha çok kayıt olan kullanıcı yalnız o sitelerle çalışır. `example.com` yazmak `www.example.com`
adresini de kapsar.

| | Sınırlı hesap |
|---|---|
| Ekranlar | **Durum**, **Saldırılar**, **Engellenenler ve izinliler**, **Siteler**, her sitenin sayfası ve **Ayarlar** |
| Sayılar | Yalnız kendi sitelerine gelen isteklerden hesaplanır |
| Kullanamadıkları | Gelişmiş mod, karar şeridi, **Hızlı ban**, genel mod, komut araması, tam IP profili |
| Gördüğü kurallar | Yalnız kendi sitelerinden birine bağlı olanlar |
| Ekleyebildiği kurallar (operatör) | Kendi siteleri için ülke engeli ve adres (URL) kuralı. Panelde bunun yolu, kendi sitesine ait öneride **Uygula** düğmesidir |
| Ekleyemediği kurallar | IP, ağ, ağ sahibi ve parmak izi kuralları; bunlar bütün siteleri etkiler |
| Geri alma ve kaldırma (operatör) | Yalnız kendi sitelerinin kuralları |
| Denetim kaydı | Kendi sitelerindeki değişiklikler ve kendi girişleri. Öteki kişiler "Panel" olarak görünür |

**Ne yapayım?** penceresi adresi yine açıklar, ama düğme göstermez. Sitelerle sınırlı yönetici yalnız operatör yetkisine sahiptir.
Sınırlı hesapta **Ayarlar** içinde yalnız **Hesabım** ve **Denetim kaydı** çalışır. Öteki bölümler hata gösterir; ilk açılan
**Genel** bölümü de bunlardandır. Dili değiştirmek için menünün altındaki seçiciyi kullanın.

### Parolanızı değiştirin

1. **Ayarlar → Hesabım** bölümünü açın.
2. **Parolamı değiştir** altında mevcut parolayı, sonra yeni parolayı iki kez yazın (en az 10 karakter).
3. **Parolayı değiştir** düğmesine basın. Öteki cihazlardaki oturumlarınız kapanır.

### İki adımlı doğrulama

1. **Ayarlar → Hesabım** bölümünde **İki adımlı doğrulamayı aç** düğmesine basın.
2. QR kodunu doğrulama uygulamasıyla tarayın ya da anahtarı elle girin.
3. 6 haneli kodu yazıp **Onayla** düğmesine basın. Öteki cihazlardaki oturumlarınız kapanır.

Kapatmak için geçerli bir kod yazıp **Kapat** düğmesine basın. Telefonunu kaybeden kullanıcı için yönetici, **Düzenle** ile
kullanıcıyı açıp **İki adımlı doğrulamayı kapat** düğmesine basar. Kurtarma kodu yoktur.

### Oturumlar

**Açık oturumlarım**, cihazlarınızı IP adresi ve son kullanımla listeler. **Oturumu kapat** birini, **Öteki cihazların oturumunu
kapat** şu anki dışında hepsini sonlandırır. Yönetici bütün kullanıcıların oturumlarını **Ayarlar → Kullanıcılar → Bütün
oturumlar** altında görür.

### Giriş kilidi

15 dakika içinde 5 hatalı girişten sonra panel o kullanıcı adı ve o IP adresi için yeni denemeleri reddeder. Giriş sayfası kaç
dakika kaldığını yazar; en çok 15 dakikadır. Kilit sırasındaki denemeler süreyi uzatmaz. Hatalı girişler denetim kaydındadır.

### Parolayı sunucudan sıfırlayın

Sunucuda root erişimi olan kişi bunu eski parolayı bilmeden yapabilir:

```bash
cd /opt/serverperimeter
./serverperimeter user list
./serverperimeter user passwd admin
```

Komut yeni parolayı sorar ve kullanıcının oturumlarını kapatır. İki adımlı doğrulamayı kapatmaz ve giriş kilidini kaldırmaz.
Tek yönetici telefonunu kaybettiyse ikinci bir yönetici oluşturun ve ilkinin iki adımlı doğrulamasını oradan kapatın:

```bash
./serverperimeter user add rescue --role admin
```

## 5. API anahtarları ve yapay zekâ ajanları

### API anahtarları (yönetici)

Betikler parola yerine API anahtarı kullanır.

1. **Ayarlar → Kullanıcılar** bölümünü açıp **API anahtarları** başlığına inin.
2. **Yeni anahtar** düğmesine basın. Ad, rol ve gerekiyorsa görebileceği siteleri girin.
3. **Anahtar oluştur** düğmesine basıp anahtarı kopyalayın. Yalnız bir kez gösterilir.

Her betiğe ayrı anahtar verin: denetim kaydında anahtarın adı yazar, **İptal et** de yalnız o betiği durdurur. İptal geri alınamaz.
Panel erişim listesi doluysa anahtarı kullanan makine de listede olmalıdır.

### Yapay zekâ ajanı bağlayın (MCP)

Claude Code gibi bir ajan sitelerinizin durumunu okuyabilir, izin verirseniz kural da ekleyebilir. Ayarlar **Ayarlar → Yapay zekâ
ajanları (MCP)** bölümündedir. Her istemci türünün yapılandırması ve araç listesi [mcp.md](mcp.md) belgesindedir (İngilizce).

1. İzleyici rolüyle bir API anahtarı oluşturun.
2. **Ajanı bağlama** altındaki yapılandırmayı kopyalayıp anahtarınızı yerine yazın.
3. Ajana panelin durumunu sorun.

| Güvenlik anahtarı | Varsayılan | Anlamı |
|---|---|---|
| **Ajanlar bağlanabilsin** | açık | Kapalıyken hiçbir anahtar MCP adresini kullanamaz |
| **Ajanlar değişiklik yapabilsin** | kapalı | Kapalıyken ajanlar, rolleri ne olursa olsun yalnız okur |
| **En uzun kural süresi** | 7 gün | Ajanın eklediği kuralların süre sınırı |
| **10 dakikada en çok değişiklik** | 20 | Her anahtar için ayrı sayılır |

Ajan, anahtarının yetkisinden fazlasını yapamaz. Operatör anahtarı varsa ve değişiklik açıksa, yanıldığında canlı sitelerde gerçek
ziyaretçileri engelleyebilir. Ajanınızın kendi onay sorusunu açık tutun.

## 6. Uyarılar ve günlük özet

### Telegram uyarıları (yönetici)

1. Telegram'da @BotFather ile konuşup `/newbot` yazın. Size bir jeton verir.
2. Botu uyarıların gideceği gruba ekleyin ya da bota bir mesaj yazın.
3. **Ayarlar → Uyarılar** bölümünü açın. **Bot token** ve **Chat ID** alanlarını doldurun. Grup kimlikleri eksi ile başlar.
4. **Uyarılar etkin** kutusunu işaretleyip **Kaydet** düğmesine basın.
5. **Test mesajı gönder** düğmesine basın.

| Panel şu durumda mesaj gönderir | Varsayılan |
|---|---|
| bütün siteler birlikte saniyede bu kadar istek alırsa | 150 |
| bir sitenin 5 dakikadaki isteklerinin bu oranı sunucu hatasıyla biterse (en az 20 istek ve 5 hata) | %5 |
| kural kapsamında olmayan tek bir adres dakikada bu kadar istek gönderirse | 300 |
| bir site ya da yol her zamankinin bu kadar katı istek alırsa | 3 |
| bir sitenin ciddi sorunu varsa (%10 sunucu hatası ya da 5 saniyenin üstünde yanıt süresi) | sabit |

Aynı uyarı en çok 15 dakikada bir gönderilir. İlk dört değeri aynı sayfada değiştirebilirsiniz.

Sayısal Telegram kimliği **İzinli kullanıcılar** alanında yazan kişiler o sohbette komut gönderebilir. Bu listedeki herkes adres
engelleyebilir; listeyi kısa tutun.

| Komut | Ne yapar |
|---|---|
| `/stats`, `/top`, `/health`, `/anomalies` | Trafiği, en yoğun adresleri, site sağlığını ve olağan dışı trafiği gösterir |
| `/ban <adres> [süre]` | Adresi ya da ağı engeller |
| `/unban <kural numarası>` | Kuralı kaldırır |
| `/help` | Komutları listeler |

### Günlük özet

Yönetici **Ayarlar → Günlük özet** bölümünden dünün sayılarının günde bir kez gönderilmesini açabilir: istekler, engellenenler,
sunucu hataları, yanıt süresi, eklenen kurallar, hatalı girişler ve en yoğun siteler. Başta kapalıdır.

1. **Her gün dünün özetini gönder** kutusunu işaretleyip saati seçin. Varsayılan, panel saat dilimine göre 09:00'dur.
2. Nereye gideceğini seçin: Telegram (uyarılarla aynı sohbet), webhook ya da e-posta.
3. **Önizleme** bölümüne bakın. Gerçek veriyle oluşturulur ve gidecek mesajın aynısını gösterir.
4. **Kaydet** düğmesine basın. **Şimdi gönder** hem kaydeder hem hemen gönderir.

E-posta aynı makinedeki posta sunucusundan (127.0.0.1:25) gider. Trafik olmayan gün için bir şey gönderilmez. Webhook adresi bu
sayfada değildir: herhangi bir IP profilini açın, **Eşik uyarıları** altındaki **Otomasyon ayarları (eşik, günlük özet, webhook)**
düğmesine basın.

## 7. Yedekleme ve geri yükleme

**Ayarlar → Yedekleme** bölümü bütün siteleri gören yöneticiler içindir.

### Yedekte ne var

| Dosyada var | Yalnız isterseniz | Dosyada yok |
|---|---|---|
| Engel ve doğrulama kuralları | Kullanıcılar ve API anahtarları (parolalar ve anahtarlar yalnız özet olarak) | İstatistikler ve istek günlükleri |
| Elle eklenen izinler | Gizli anahtarlar: Telegram jetonu, AbuseIPDB anahtarları, webhook adresi ve kullanıcılar da seçiliyse iki adımlı doğrulama sırları | Denetim kaydı |
| Koruma ayarları, uyarılar, panel erişim listesi, panel ayarları | | Açık oturumlar |
| IP notları, izleme listesi ve vakalar | | İndirilen engel listeleri ve doğrulanan botlara otomatik verilen izinler; panel bunları yeniden oluşturur |

`config.json` (yollar ve portlar), `haproxy.cfg` ve TLS sertifikası da dosyada yoktur. Sunucunun tam kopyası için
[install.md](install.md#backup) belgesinin yedekleme bölümünü izleyin.

### Yedek indirin

1. **Ayarlar → Yedekleme** bölümünü açın.
2. Kullanıcıların ve gizli anahtarların eklenip eklenmeyeceğini seçin. Dosya şifrelenmez: içinde gizli anahtar varsa dosyayı açan
   herkes okuyabilir.
3. **Yedeği indir** düğmesine basın.

**Her gün otomatik yedek al** başta açıktır. Sunucuda son 14 günlük kopya durur. Bu kopyalarda kullanıcılar vardır, gizli
anahtarlar yoktur. Kopyalar panelle aynı disktedir; indirdiğiniz bir dosyayı başka bir yerde de saklayın.

### Geri yükleyin

1. **Yedekten geri yükle** altında dosyayı seçip **Dosyayı incele** düğmesine basın. Henüz hiçbir şey değişmez.
2. Uyarıları ve tabloyu okuyun: neler yeni, farklı, yalnız burada ya da aynı. **Devam** düğmesine basın.
3. Yükleme biçimini seçin:

   | Biçim | Burada eksik olan | Farklı olan | Yalnız burada olan |
   |---|---|---|---|
   | **Birleştir** | eklenir | yedekteki değer yazılır | kalır |
   | **Değiştir** | eklenir | yedekteki değer yazılır | kaldırılır |

4. Bölümleri seçin. Onaylamak için sunucunun adını yazıp **Geri yükle** düğmesine basın. İncelemeden sonra 15 dakikanız vardır.

Panel, yüklemeden önce şimdiki yapılandırmanın kopyasını sunucuya kaydeder; son 10 kopya tutulur. Geri yükleme denetim kaydından
geri alınamaz. Eski duruma dönmek için o kopyayı **Değiştir** ile yükleyin. **Şimdiki gizli anahtarları güvenlik kopyasına ekle**
kutusunu işaretlemediyseniz üzerine yazılan gizli anahtarlar kaybolur.

- Kurallar hemen uygulanır. Bazı ayarlar HAProxy'yi yeniden yükler.
- Kendi hesabınız değiştirilmez ve silinmez.
- Şu anki adresinizi içermeyen panel erişim listesi reddedilir.
- Hız sınırı ya da karar sırası uygulanamazsa önceki ayar kalır ve sonuç sayfası bunu yazar.
- Eklenti ayarları panel hizmeti yeniden başlayınca geçerli olur.

## 8. Denetim kaydı ve geri alma

**Ayarlar → Denetim kaydı**, kimin neyi ne zaman yaptığını gösterir. Başta kişilerin son 7 gündeki işlemleri görünür. Süzgeçlerle
kendiliğinden yapılanları, tek bir kişiyi, tek bir işlem türünü, bir metni ya da 30 güne kadar geçmişi görebilirsiniz. API
anahtarıyla yapılan işlemde anahtarın adı yazar. Telegram'dan gönderilen işlemlerde kişinin adı değil "Telegram" yazar.

Notlar, vaka metinleri ve benzeri girdiler 120 karaktere kısaltılarak görünür. Parola, anahtar ve jetonlar kayda hiç yazılmaz;
yalnız bir değerin kaydedildiği ya da silindiği yazar. Bellek, MySQL ve Googlebot sekmelerindeki işlemlerde kişinin adı, altında da
sekme yazar. Eski kayıtlarda yalnız sekme görünür.

Bir işlemi geri almak için son sütundaki **Geri al** düğmesine basın. Geri alma da kaydedilir.

| Geri alınabilir | Geri alınamaz |
|---|---|
| Kural ya da izin ekleme, kaldırma, değiştirme | Genel mod: öteki modu elle seçin |
| İstek gelmediği için düşen kural | Sabit süresi dolan kural: yeniden ekleyin |
| Bir IP'nin notu, etiketleri ya da izleme kaydı (sonradan yeniden değişmediyse) | Yanlış pozitif işaretleri ve vaka dosyaları |
| Yönetici için: bot, ters DNS ve User-Agent kuralları, tehdit listeleri, tuzak adresler, hız sınırı ve doğrulama ayarlarındaki değişiklikler | Karar sırası: elle geri değiştirin ya da o ekrandaki **Varsayılan** düğmesini kullanın |
| | Otomatik savunma ayarları, ajan ayarları, sunucu yolları |
| | Kullanıcılar, parolalar, API anahtarları |
| | Yedekten geri yükleme: öncesinde alınan kopyayı yükleyin |
| | Sonlandırılan süreçler, yeniden başlatılan servisler, durdurulan MySQL sorguları, silinen kayıtlar |

Kaldırılan bir kuralın sabit süresi bu arada dolduysa kural geri getirilemez.

## 9. Dil, saat dilimi ve ürün adı

Bunlar **Ayarlar → Genel** bölümündedir.

| Ayar | Kimin için | Etkisi |
|---|---|---|
| **Dilim**, **Temam** | Siz, bu tarayıcıda | Hemen uygulanır. İkisi menünün altında da vardır |
| **Panel saat dilimi** | Herkes (yönetici değiştirir) | Bütün saatler bu dilimde gösterilir |
| **Bildirim dili** | Herkes (yönetici değiştirir) | Telegram, webhook ve e-posta metinlerinin dili |
| **Ürün adı** | Herkes (yönetici değiştirir) | Menüde, giriş sayfasında ve doğrulama uygulamasında görünür. En çok 40 karakter |

Dil listelerinde sürümünüzdeki diller bulunur. Çevrilmemiş metinler kaynak dil olan Türkçe görünür.

**Durum** ekranındaki "Bugün" ve "Dün" sunucunun saat dilimine göredir. Günlük özet mesajı panel saat dilimini kullanır. İki dilim
farklıysa sayılar da farklı olabilir.

## 10. Eklentiler

Panelin işi HAProxy'yi korumaktır. Sunucu izleme ekranları isteğe bağlıdır. Yönetici bunları **Ayarlar → Genel → Eklentiler**
altından açar ve kapatır.

| Eklenti | Ekranlar | Kapatınca |
|---|---|---|
| **Bellek izleme** | **Bellek** | Ekran ve verisi hemen kalkar. Arka plan işi panel hizmeti yeniden başlayınca durur |
| **MySQL izleme** | **MySQL** | Aynı |
| **Sunucu durumu** | **Sunucu durumu**, **Sunucunun kendi istekleri** | Ekranlar menüden kalkar |

Başta, bir eklenti yalnız izlediği şey sunucuda varsa açıktır. **bu sunucuda bulunamadı** işareti, eklentiyi açmanın işe yarar bir
şey göstermeyeceği anlamına gelir.

## 11. Gelişmiş ekranlar

Menünün altından **Gelişmiş** seçin.

| Grup | Ekran | Ne işe yarar |
|---|---|---|
| **Durum** | **Genel** | Temel sayılar, canlı grafik, ülkeler, alan adları ve en yoğun adresler |
| | **Trafik** | İstekler nereden gelip nereye gidiyor, yanıt süreleri, yoğun saatler |
| | **Coğrafya** | İstekler haritada; ülke için işlem yapma |
| | **Canlı log** | İstekler geldikçe görünür; sorgu dili, tekrar oynatma ve Telegram mesajı için **Bu süzgeci izle** |
| | **Geçmiş** | Son 7 günün günlüklerinde arama, sonucu CSV olarak indirme |
| **Tehditler** | **Tehdit** | Saldırı kampanyaları, tespitler, ilişki grafiği, tehdit haritası, tehdit listeleri ve otomatik savunma |
| | **Engellenenler** | Yalnız engellenen istekler, nedenine göre |
| | **AbuseIPDB** | AbuseIPDB listesi nedeniyle engellenen adresler ve ayarları. API anahtarı gerekir |
| **Kurallar ve izinler** | **Kurallar** | Etkin kurallar, kural ekleme, hız sınırı, doğrulama ayarları, Cloudflare bölgeleri |
| | **İzin listesi** | Bir adresi geçiren bütün kaynaklar; elle kayıt ekleme ve kaldırma |
| | **Karar sırası** | İzin ve engel katmanlarının sırası; bir isteğin nerede duracağını gösteren sınama |
| | **Ülkeler** | Ülkeye göre engelleme, doğrulama isteme ya da yalnız ölçme |
| | **URL koruma** | Bir adres kalıbının ne sıklıkta istenebileceğini sınırlama |
| | **Veri merkezi / VPN** | Trafiğinizdeki barındırma ve VPN ağları; bir şirketin tamamını engelleme ya da doğrulamaya alma |
| | **Ters DNS** | Adresin kayıtlı alan adına göre izin verme ya da engelleme |
| **Botlar** | **Botlar** | Her doğrulanan bot için politika, sahte botlar, robots.txt uyumu |
| | **Googlebot** | Gerçek ve sahte Google tarayıcıları, sitelere göre tarama sağlığı |
| | **User-Agent** | Programın kendine verdiği ada göre izin verme, doğrulama isteme ya da engelleme |
| **Sunucu** | **Sunucu durumu** | İşlemci, bellek, disk ve servisler; her sitenin sağlığı |
| | **Bellek** | Belleği kim kullanıyor, servisler, zamanlanmış işler, bellek tükenmesi |
| | **MySQL** | Canlı sorgular, kilitler, yavaş sorgular ve tablolar |
| | **Sunucunun kendi istekleri** | Sunucunun kendi adreslerinden gelen, öteki ekranlarda gösterilmeyen istekler |
| **Ayarlar** | **Ayarlar** | Basit moddaki bölümlerin aynısı |

Bir IP adresine tıklayınca profili yeni pencerede açılır: istekleri, onu etkileyen kurallar, notlar, izleme ve vakalar.

Üst çubuktaki **Hızlı ban**, bir adresi ya da ağı önizleme göstermeden engeller. Orada da engellemek için **Cloudflare'e de gönder**
kutusunu işaretleyin; bu yalnız **Kurallar** ekranında **Cloudflare bölgeleri** altında listelenen bölgelerde çalışır.

## 12. Sorun giderme

### Giriş yapamıyorsunuz

| Gördüğünüz | Ne yapmalı |
|---|---|
| "Kullanıcı adı ya da parola hatalı." | Yeniden deneyin ya da yöneticiden yeni parola isteyin. Sunucudan: [parolayı sıfırlayın](#parolayı-sunucudan-sıfırlayın) |
| "Doğrulama kodu hatalı ya da eksik." | Telefonunuzun saatinin doğru olduğuna bakın. Telefon kaybolduysa yönetici iki adımlı doğrulamanızı kapatır |
| "Çok fazla hatalı deneme." | Yazan süre kadar bekleyin. Panel hizmetini yeniden başlatmak da kilidi kaldırır |
| "Henüz kullanıcı yok." | Sunucuda ilk yöneticiyi oluşturun: `/opt/serverperimeter` içinde `./serverperimeter user add admin` |
| "Erişim reddedildi" ile başlayan düz yazı sayfası | IP adresiniz panel erişim listesinde değildir. Aşağıya bakın |
| Sayfa açılmıyor | `systemctl status serverperimeter` çıktısına ve güvenlik duvarına bakın |

### Panel erişim listesi yüzünden dışarıda kaldınız

**Ayarlar → Panel erişimi**, paneli hangi adreslerin açabileceğini sınırlar. Boş liste sınır yok demektir. Panel, kendi adresiniz
olmadan listeyi kaydetmenize izin vermez; ama adresiniz sonradan değişebilir. Sunucunun kendisinden gelen bağlantılar her zaman
izinlidir:

1. Bilgisayarınızda `ssh -L 6969:127.0.0.1:6969 root@<sunucu>` komutunu çalıştırıp açık bırakın.
2. `https://127.0.0.1:6969/` adresini açıp giriş yapın. Tarayıcı sertifika uyarısı gösterebilir.
3. **Ayarlar → Panel erişimi** bölümünde listeyi düzeltip **Listeyi kaydet** düğmesine basın.

### Bir şey kullanılamıyor

| Gördüğünüz | Anlamı |
|---|---|
| Eklentinin yanında **bu sunucuda bulunamadı** | İzlediği yazılım kurulu değildir ya da bilinen yerde değildir |
| "Bu özellik lisans gerektirir." | Ekran ücretli bir modüle aittir. Bkz. [Lisans](#14-lisans) |
| "Bu eklenti kapalı." | Yönetici **Eklentiler** altından kapatmıştır |
| "Bu hesap yalnız kendi sitelerinin özet ekranlarını görebilir." | Hesabınız bazı sitelerle sınırlıdır |
| "Bu ayarları yalnız yönetici değiştirebilir." | Görebilirsiniz, değiştiremezsiniz |
| İstek olduğu hâlde **Siteler** ekranında **Panel henüz hiçbir siteyi tanımıyor.** | Sunucuda cPanel yoktur ve henüz hiçbir alan adı yeterince başarılı yanıt almamıştır. Alan adlarını **Ayarlar → Genel → Siteler** bölümüne yazın; bkz. [Siteler](#3-siteler) |
| Site sayfasında **… için ölçüm yok** | Site son 5 dakikada istek almamıştır |
| Kurulum sayfasında **erişim izni yok**, **bulunamadı** ya da başka bir hata durumu | Panel o yolu kullanamıyordur. [install.md](install.md#troubleshooting) belgesindeki sorun giderme tablosuna bakın |

### Kurallar ya da istekler yanlış görünüyor

| Sorun | Neye bakmalı |
|---|---|
| Gerçek ziyaretçiler engelleniyor | Adreslerini **Engellenenler ve izinliler** ekranında sorun. **Karar sırası**, isteği hangi katmanın durdurduğunu gösterir |
| Kural etki etmiyor | Genel mod **Herkese izin** mi? Adres izin listesinde mi? Kurulum sayfasında **HAProxy yönetim soketi** denetimi geçiyor mu? |
| Hiç istek yok | Kurulum sayfasındaki **HAProxy günlük dosyası** satırı; dosya yok mu, biçimi mi farklı, saat dilimi mi farklı, bunu yazar |
| Bütün ziyaretçiler aynı adresten görünüyor | HAProxy'nin önündeki vekil sunucu tanımlı değildir; [install.md](install.md#haproxy-details) belgesinde "Cloudflare or another proxy in front" bölümüne bakın |

### Günlükler

Panel sistem günlüğüne yazar. Kurulum betiği birime `serverperimeter` adını verir; elle kurulan sunucularda adı farklı olabilir.

```bash
journalctl -u serverperimeter -n 100
journalctl -u serverperimeter -f
```

HAProxy'nin kendi mesajları `journalctl -u haproxy` ile görülür. İstek günlüğü, kurulum sayfasında **HAProxy günlük dosyası** olarak
gösterilen dosyadır.

## 13. Sözlük

Ekranda noktalı çizgiyle gösterilen terimlerin üzerine gelince aynı açıklama çıkar.

| Terim | Anlamı |
|---|---|
| **Adres kalıbı** | Sayfa adreslerini tarif eden kalıp (düzenli ifade). Kural, adresi bu kalıba uyan isteklere uygulanır. |
| **Ağ** | Ardışık IP adreslerinden oluşan aralık (CIDR). Kural bu aralıktaki bütün adreslere uygulanır. |
| **Ağ sahibi** | Adresin bağlı olduğu internet sağlayıcısı ya da veri merkezi (ASN). |
| **Doğrulama istenen** | Ziyaretçiye kısa bir tarayıcı sınaması gösterilir. Gerçek tarayıcı kendiliğinden geçer; basit botlar geçemez. Gelişmiş ekranlarda adı challenge'dır. |
| **Doğrulanmış arama botu** | Google ya da Bing gibi bir arama motoruna ait olduğu, IP adresi denetlenerek doğrulanmış tarayıcı. |
| **Hız sınırı** | Bir adresin belirli sürede gönderebileceği istek sayısı. Sınırı aşan istekler durdurulur. |
| **Kötüye kullanım listesi** | Başka sunucuların şikâyet ettiği IP adreslerinin ortak listesi (AbuseIPDB). |
| **Parmak izi** | Bağlantının teknik imzası. Aynı yazılım IP değiştirse de aynı parmak iziyle gelir. |
| **Tarayıcı kimliği** | Tarayıcının ya da programın kendini tanıttığı metin (User-Agent). Gönderen istediği gibi yazabilir. |
| **Tehdit listesi** | Saldırı kaynağı olarak yayımlanan IP adreslerinin düzenli indirilen listeleri. |
| **Ters DNS** | IP adresinin kayıtlı alan adı. Arama botlarının gerçek olup olmadığı bununla doğrulanır. |
| **Tuzak adres** | Gerçek ziyaretçinin açmayacağı, yalnız tarama yapan programların bulduğu adres (honeypot). Açan adres engellenir. |
| **Yanıt süresi** | 100 isteğin 95'i bu süreden hızlı yanıtlandı (p95). Ortalamadan daha dürüst bir ölçüdür: yavaş istekleri gizlemez. |

## 14. Lisans

**Ayarlar → Lisans**, lisansın hangi modülleri ne zamana kadar açtığını gösterir. Kurallar, modlar, doğrulama sayfası ve site
ekranları lisanssız çalışır. Lisans bitince ücretli modüllerin ekranları kapanır; kurallarınız ve kayıtlarınız yerinde kalır.

Lisans, bu sunucunun dışarı çıktığı IPv4 adresine aittir. Yönetici onu bir kez alır:

1. **Ayarlar → Lisans** bölümünü açıp **Bu sunucunun lisansını al** düğmesine basın.
2. Panel, lisans sunucusunun gördüğü adresi gösterir. Bu adrese kayıtlı lisans yoksa **Bu adrese lisans satın al** ya da
   **Var olan lisansı bu adrese taşı** bağlantısını kullanın, sonra **Şimdi denetle** düğmesine basın.

OPNsense'te lisans ilk alındığında cihaza bağlanır; sonra adres değişebilir.

Bundan sonra panel lisansı kendisi yeniler. Lisans sunucusuna makine kodunu, bu kurulumun rastgele numarasını, sunucunun son
açılışını ayırt eden kodu, önceki yanıtın jetonunu ve program sürümünü gönderir; ziyaretçi ya da site verisi göndermez.
**Otomatik yenilemeyi kapat** bunu durdurur, lisans bitiş tarihine kadar kalır.

| Gördüğünüz | Ne yapmalı |
|---|---|
| "Lisans sunucusuna ulaşılamadı" | Önce bir şey yapmanız gerekmez: lisans bitiş tarihine kadar geçerlidir ve panel yeniden dener. Sürerse sunucunun dışarıya HTTPS bağlantısı açabildiğine bakın |
| Lisansınız olduğu hâlde "… için kayıtlı lisans yok" | Sunucunun adresi değişmiştir ya da lisans başka sunucuya aittir. Hesap sayfasında taşıyıp **Şimdi denetle** düğmesine basın |
| "… için alınan lisans başka bir cihaza bağlı" (OPNsense) | Hesap sayfasında aktarıp **Şimdi denetle** düğmesine basın |
| "… için lisans askıya alındı" | Hesabınızı açın; nedeni orada yazar |
| "Bu lisans birden çok sunucuda kullanılıyor" | Gösterilen tarihe kadar her sunucu için ayrı lisans alın ya da öteki sunucularda paneli kapatın |

**Lisans metnini elle gir** bölümü internete çıkamayan sunucular içindir. Metni kaydedince otomatik yenileme kapanır. Komut
satırındaki karşılığı ve gönderilenlerin tam listesi [install.md](install.md#licence) belgesindedir.
