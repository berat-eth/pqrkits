# pqrkit kılavuzu

## 1. Hangi işlevi kullanmalıyım?

| İhtiyaç | Kullan | Ek yük |
|---|---|---|
| Veritabanı alanı, küçük veri | `seal` / `open` | 82 bayt |
| Şifreleyen taraf veriyi okuyamasın (ör. yedek alan sunucu) | `sealTo` / `open` | 1178 bayt |
| Büyük dosya | `sealer` / `opener` | ek olarak 64 KiB başına 16 bayt |
| İki taraf arasında canlı iletişim | `Handshake` / `Session` | mesaj başına 58 bayt |

**Bağlam (`context`)**: verinin nereye ait olduğunu söyleyen metin. Şifreli verinin içinde saklanmaz ama açarken
aynısı verilmelidir. `"kiracı/tablo/kayıt/alan"` biçiminde kullanın; böylece bir kaydın şifreli değeri başka kayda
kopyalanırsa açılmaz. Bağlam gizli bilgi içermemelidir.

## 2. Kurulum

Paketler henüz yayınlanmadı; kaynaktan derlenir. Rust 1.89+, Node 20.11+, Python 3.10+ gerekir.

```
node test.mjs
```

Bu komut her şeyi derler ve sınar. Ardından:

| Dil | Kullanım |
|---|---|
| Node.js | `npm install /yol/node` |
| Python | `python` klasöründe `maturin build --release`, sonra çıkan `.whl` dosyasını `pip install` |
| Rust | `pqrkit = { path = "/yol/core" }` |
| Komut satırı | `target/release/pqrkit` |

## 3. Anahtarlık

### Node.js
```js
import { readFileSync, writeFileSync } from "node:fs";
import { Keyring, sealTo } from "pqrkit";

const ring = new Keyring();
writeFileSync("ring", ring.export(process.env.RING_PASSWORD));
const same = Keyring.import(readFileSync("ring"), process.env.RING_PASSWORD);

const box = ring.seal("gizli", "kiraci-7/musteri/42/iban");
const text = ring.open(box, "kiraci-7/musteri/42/iban").toString();

const forBackup = sealTo(ring.publicKey, "yedek verisi", "yedek");
```

### Python
```python
from pqrkit import Keyring, OpenError, seal_to

ring = Keyring()
saved = ring.export("uzun bir parola")
same = Keyring.load(saved, "uzun bir parola")

box = ring.seal(b"gizli", "kiraci-7/musteri/42/iban")
try:
    data = ring.open(box, "kiraci-7/musteri/42/iban")
except OpenError:
    ...
```

### Rust
```rust
let ring = pqrkit::Keyring::new();
let sealed = ring.seal(b"gizli", b"baglam");
let data = ring.open(&sealed, b"baglam")?;
```

### Anahtar yenileme
```js
const yeni = ring.rotate();
writeFileSync("ring", ring.export(secret));
```
- Yeni veri yeni anahtarla şifrelenir, eski veri okunmaya devam eder.
- **Yenilemeden sonra anahtarlığı kaydedin** ve kullanan her sürece dağıtın. Yeni anahtarı bilmeyen süreç yeni
  veriyi açamaz. Birden çok sunucuda önce yeni anahtarlığı okuyanlara, en son yazana verin.
- `ring.ids` anahtarları eskiden yeniye listeler; şifreli verinin 2-9. baytları hangi anahtarın kullanıldığını gösterir.

### Bilerek yok etme
`ring.forget(id)` eski anahtarı siler; o anahtarla şifrelenmiş veri **geri dönüşsüz** okunamaz olur. Saklama süresi
dolan veri için kullanılabilir. Anahtarlığın bütün eski kopyaları da silinmelidir, yoksa veri hâlâ açılabilir.

## 4. Büyük dosyalar

```js
import { createReadStream, createWriteStream } from "node:fs";
import { pipeline } from "node:stream/promises";

async function* transform(source, machine) {
  for await (const part of source) yield machine.update(part);
  yield machine.finish();
}

await pipeline(createReadStream("a"), (s) => transform(s, ring.sealer("a")), createWriteStream("a.pqr"));
await pipeline(createReadStream("a.pqr"), (s) => transform(s, ring.opener("a")), createWriteStream("a.new"));
```

`opener.update` yalnız doğrulanmış parçaları verir, ancak dosyanın **eksiksiz** olduğu `finish` hatasız dönünce
kesinleşir. Çıktıyı geçici dosyaya yazıp ancak ondan sonra kullanın.

## 5. Oturum (deneysel)

İki taraf birbirinin açık anahtarını önceden ve güvenilir bir yoldan bilmelidir.

```js
const handshake = new Handshake(bobPublicKey);
gonder(handshake.hello);

const bob = Session.accept(bobRing, alicePublicKey, hello);
gonder(bob.reply);

const alice = handshake.finish(aliceRing, reply);
bobReceived = bob.receive(alice.send("merhaba", "a-b"), "a-b");
```

- Her mesajın anahtarı ayrıdır ve kullanılınca silinir.
- Kayıp ve sırası bozuk mesajlar kabul edilir (en fazla 1024 atlama), tekrar gelen mesaj reddedilir.
- Reddedilen mesaj oturumu bozmaz.
- `needsRekey` iki dakika sonra `true` olur: yeni bir `Handshake` yapıp eski oturumu bırakın. Kütüphane bunu
  zorlamaz, böylece iletişim beklenmedik anda kesilmez.
- Kabul eden taraf, karşıdakinin gerçek olduğunu ilk başarılı `receive` ile öğrenir. O ana kadar önemli bir işlem yapmayın.
- Taşıma katmanı size aittir: WebSocket, TCP, kuyruk. Mesaj sınırlarını korumalıdır.

### WireGuard ile kullanmak (isteğe bağlı)
```js
const psk = session.derivePsk("wireguard").toString("base64");
```
İki uç aynı değeri hesaplar; WireGuard'ın `PresharedKey` alanına siz yazarsınız. pqrkit WireGuard'a bağımlı değildir
ve ayarına dokunmaz. Bu kullanım gerçek bir WireGuard kurulumunda denenmedi.

## 6. Komut satırı

Anahtarlık dosyası `PQRKIT_KEY` (64 onaltılık hane) ya da `PQRKIT_PASSWORD` ile korunur.

```
pqrkit new ring                          anahtarlık oluştur
pqrkit seal ring baglam < a > a.pqr      şifrele
pqrkit open ring baglam < a.pqr > a      çöz
pqrkit public ring > ring.pub            açık anahtarı çıkar
pqrkit seal-to ring.pub yedek < a > b    açık anahtarla şifrele
pqrkit rotate ring                       anahtarı yenile
pqrkit ids ring                          anahtarları listele
pqrkit forget ring KIMLIK                eski anahtarı yok et
pqrkit bind ring kurtarma.txt            anahtarlığı bu Windows hesabına da bağla
pqrkit recover ring kurtarma.txt         kurtarma dosyasıyla başka hesaba ya da cihaza izin ver
```

- `open` sıfırdan farklı kodla biterse çıktıyı kullanmayın.
- Windows'ta bu yönlendirmeleri `cmd` ile yapın; PowerShell 5 ikili veriyi bozar ve `<` işaretini desteklemez.
- Yarıda kalan bir `rotate` ya da `forget` geride `ring.new` bırakırsa asıl dosya bozulmamıştır; `.new` dosyasını silip yineleyin.

### Cihaza bağlama (Windows)
`bind` rastgele bir cihaz anahtarı üretir. Anahtarlık bundan sonra parola **ve** cihaz anahtarı birlikteyken açılır.

| Dosya | İçerik | Nerede durmalı |
|---|---|---|
| `ring` | Şifreli anahtarlık | Bilgisayarda, yedeği alınmış |
| `ring.device` | Cihaz anahtarı, DPAPI ile bu Windows hesabına kilitli | `ring` dosyasının yanında |
| `kurtarma.txt` | Cihaz anahtarının **açık** hâli | Yalnız çevrimdışı (USB, kasa); bilgisayardan silin |

- Yeni bilgisayarda `ring` dosyasını kopyalayın, `recover` çalıştırın, aynı parolayı kullanın.
- Windows yeniden kurulduysa önce eski `ring.device` dosyasını silin, sonra `recover` çalıştırın.
- `bind` öncesinden kalan `ring` kopyaları yalnız parolayla açılır; onları silin.
- Kurtarma dosyası ile Windows hesabı birlikte kaybolursa anahtarlık bir daha açılamaz.
- Yalnız `ring` çalındığında korur. Windows oturumunuzu ele geçirene karşı korumaz. Diskin tamamı çalınırsa cihaz
  anahtarının koruması Windows parolanızın gücüne bağlıdır; BitLocker kullanın.

Node ve Python'da aynı iş için ikinci sır verilir: `ring.export(parola, cihazAnahtari)`,
`Keyring.import(veri, parola, cihazAnahtari)`, Python'da `Keyring.load(veri, parola, cihaz_anahtari)`.

### Örnek: okunamayan yedek
```
pg_dump -Fc veritabani | pqrkit seal-to ring.pub yedek > yedek.pqr
```
Sunucuda yalnız `ring.pub` bulunur. Anahtarlık çevrimdışı durur ve geri yüklemede kullanılır.

## 7. Servis

Dil bağlantısı olmayan uygulamalar için. Yalnız `127.0.0.1` üzerinde dinler; bu değiştirilemez.

```
PQRKIT_PASSWORD=... PQRKIT_SEAL_TOKEN=... PQRKIT_OPEN_TOKEN=... pqrkit serve ring 7447
```

| İstek | Yetki | Yanıt |
|---|---|---|
| `POST /seal?context=...` | `PQRKIT_SEAL_TOKEN` | şifreli veri |
| `POST /open?context=...` | `PQRKIT_OPEN_TOKEN` | açık veri |
| `GET /public-key` | `PQRKIT_SEAL_TOKEN` | 1216 bayt |

- Gövdeler ham bayttır, en fazla 64 MiB. Yetki `Authorization: Bearer ...` başlığıyla verilir.
- Belirteçler en az 32 karakterdir ve ayrı olmalıdır: yalnız yazan uygulamaya çözme belirteci vermeyin.
- Kodlar: `401` yetkisiz, `422` açılamadı, `429` çözme sınırı aşıldı (`PQRKIT_OPENS_PER_SECOND`, varsayılan 1000).
- Her `seal` ve `open` isteği stderr'e bir satır yazar: zaman, işlem, sonuç, bağlam. stderr'i okuyan bir hedefe bağlayın;
  dolu ve okunmayan bir boru servisi bekletir.
- Anahtarlık başlangıçta okunur; `rotate` sonrasında servisi yeniden başlatın.
- Uzak makineden erişim gerekiyorsa önüne karşılıklı TLS yapan bir vekil koyun.

## 8. Ana anahtarı nerede saklamalı?

`export` ve `import` parola yerine 32 baytlık anahtar da kabul eder. Bu, her KMS veya TPM ile çalışmak için yeterlidir;
sağlayıcıya özel kod gerekmez:

1. KMS'ten bir veri anahtarı isteyin (AWS'de `GenerateDataKey`, `AES_256`).
2. Açık hâliyle `ring.export(anahtar)` yapın, sonra bellekten bırakın.
3. Dışa aktarılan anahtarlığı ve KMS'in verdiği **sarılı** anahtarı birlikte saklayın.
4. Açılışta sarılı anahtarı KMS'e çözdürüp `Keyring.import` ile yükleyin.

TPM'de aynı 32 bayt TPM'e mühürlenir (Linux'ta örneğin `systemd-creds`). Bu akışlar gerçek bir KMS ya da TPM ile denenmedi.

**Kurtarma kopyası şart:** aynı anahtarlığı uzun bir parolayla ikinci kez dışa aktarıp çevrimdışı saklayın ve geri
yüklemeyi deneyin. KMS hesabı ya da anakart kaybolursa veriye dönmenin tek yolu budur.

## 9. Hatalar

Yanlış anahtar, yanlış bağlam ve bozuk veri aynı hatayı verir (`cannot open...`); saldırgana ipucu vermemek için ayrım
yapılmaz. Kendi tarafınızda sırayla bakın: bağlam aynı mı, `ids` içinde o anahtar var mı, veri eksiksiz taşındı mı
(ikili alan, base64).

Parolayla açma bilerek yavaştır: Argon2id 256 MiB bellek ve 4 tur kullanır. Her komut satırı çağrısı bu bedeli öder.
Sık çağrı gerekiyorsa servisi ya da `PQRKIT_KEY` kullanın. O kadar belleği olmayan makinede açma başarısız olur.

## 10. Başarım

Tek ölçüm, bu geliştirme makinesinde, Node.js üzerinden:

| İşlem | Süre |
|---|---|
| 100 bayt `seal` / `open` | 8 µs |
| 100 bayt `sealTo` / `open` | 170 / 185 µs |
| El sıkışma, iki taraf toplam | 1,2 ms |
| Oturumda `send` + `receive` | 23 µs |
| 64 MiB `seal` / `open` | 610 / 520 MiB/sn |
| Parolayla anahtarlık açma (Rust, yalnız Argon2id) | 0,9 sn |
