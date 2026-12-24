# pqrkit

Uygulamalar için hibrit, kuantum sonrası şifreleme. Tek bir Rust çekirdeği; Node.js, Python, Rust, komut satırı ya da yerel HTTP servisi üzerinden kullanılır.

> **Bağımsız denetimden geçmedi.** Kritik verileri henüz bununla korumayın. Oturum protokolü deneyseldir ve veri biçimi 1.0'dan önce değişebilir.

- **Saklanan veri:** Alanları ve dosyaları şifreler. Anahtar yenilenince eski veriyi yeniden şifrelemek gerekmez; eski anahtarlar istenirse kalıcı olarak silinir.
- **Yalnız şifreleyen makineler:** Sadece açık anahtarı bilen bir sunucu, kendisinin okuyamayacağı yedekler yazabilir.
- **Canlı iletişim:** Oturumda her mesaj ayrı anahtar kullanır, kullanılan anahtar silinir.
- **Cihaza bağlama:** Anahtarlık, parolanın yanında Windows hesabına da bağlanabilir.
- **Her yerde aynı biçim:** Python'un şifrelediğini Node.js açar.

Yalnız standart algoritmalar kullanılır: X25519 + ML-KEM-768 (X-Wing), HKDF-SHA-256, AES-256-GCM ve Argon2id.

## Hızlı başlangıç

Node.js:

```js
import { Keyring } from "pqrkit";

const ring = new Keyring();
const box = ring.seal("TR12 3456", "musteri/42/iban");
ring.open(box, "musteri/42/iban").toString();

ring.rotate();
```

Python:

```python
from pqrkit import Keyring

ring = Keyring()
box = ring.seal(b"TR12 3456", "musteri/42/iban")
ring.open(box, "musteri/42/iban")
```

İkinci değer bağlamdır: verinin nereye ait olduğunu söyler ve açarken aynısı verilmelidir.

Komut satırı (parola `PQRKIT_PASSWORD` ortam değişkeninden okunur):

```
pqrkit new ring
pqrkit seal ring notlar < mesaj.txt > mesaj.pqr
pqrkit open ring notlar < mesaj.pqr > acilan.txt
```

Windows'ta `<` ve `>` içeren satırları `cmd` ile çalıştırın; PowerShell `<` işaretini desteklemez.

## Derleme ve test

Paketler henüz yayınlanmadı. Rust 1.89+, Node.js 20.11+ ve Python 3.10+ gerekir.

```
node test.mjs
```

Bu komut her şeyi derler ve bütün testleri çalıştırır. Testler arasında, formülleri kütüphaneden ayrı olarak hesaplayan `tests/reference.py` de vardır. Şimdiye kadar yalnız Windows x64'te denendi.

## Belgeler

- [Kılavuz](docs/KILAVUZ.md): kurulum, API, komut satırı, servis, anahtar saklama
- [Matematik ve veri biçimi](docs/MATEMATIK.md): formüller, sınırlar ve koddaki yerleri
- [Durum](docs/DURUM.md): neler bitti, neler eksik
- [Güvenlik politikası](SECURITY.md) (İngilizce)

Lisans: Apache-2.0
