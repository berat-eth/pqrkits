# pqrkit: matematik ve veri biçimi

Bu belge kodu okuyup analiz edecek kişi içindir. Her formülün koddaki yeri verilir. `tests/reference.py` aynı formülleri
kütüphaneden bağımsız olarak, ML-KEM'in çok terimli işlemleri dahil, sıfırdan hesaplar.

## 1. Notasyon

`a || b` art arda ekleme, `[n]` bayt uzunluğu, `←$` düzgün rastgele seçim (işletim sistemi).

```
H(x)              = SHA-256(x)
KDF(s, t, L, i)   = HKDF-SHA-256(ikm = s, salt = t, info = "pqrkit/1/" || L || 0x00 || i)
id(pk)            = H(pk)[0..8]
```
`L` sabit etiketlerden biridir: `kem`, `seal`, `message`, `session`, `ratchet`, `psk`. Hiçbiri `0x00` içermediği için
`L || 0x00 || i` tek türlü ayrıştırılır; farklı etiketler farklı girdi demektir.

Kod: `crypto.rs` → `derive`, `random`; `keyring.rs` → `key_id`

## 2. Hibrit anahtar kapsülleme (X-Wing)

`draft-connolly-cfrg-xwing-kem-11` aynen uygulanır.

```
Anahtar      e = SHAKE256(sk[32], 96)
             (pk_M, sk_M) = ML-KEM-768.KeyGen(d = e[0..32], z = e[32..64])
             sk_X = e[64..96],  pk_X = X25519(sk_X, 9)
             pk = pk_M[1184] || pk_X[32]

Encaps(pk)   (ct_M, ss_M) = ML-KEM-768.Encaps(pk_M)
             r ←$ {0,1}^256,  ct_X = X25519(r, 9),  ss_X = X25519(r, pk_X)
             ct = ct_M[1088] || ct_X[32]

Birleştir    ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\")
```

**Neden hibrit:** `ss`'yi bulmak için hem `ss_M` hem `ss_X` gerekir. ML-KEM kırılırsa X25519 (klasik saldırgana karşı),
X25519 kırılırsa ML-KEM korur. `ct_M` özete girmez; ML-KEM'in Fujisaki-Okamoto yapısı `ct_M`'yi `ss_M`'ye zaten bağlar.
IND-CCA2 ispatı taslağın dayandığı X-Wing makalesindedir; burada yeniden ispatlanmaz.

ML-KEM-768 (`q = 3329, n = 256, k = 3, η = 2, d_u = 10, d_v = 4`):

```
t = A·s + e                       u = Aᵀ·y + e₁
v = tᵀ·y + e₂ + ⌈q/2⌋·m           m' = Compress₁(v − sᵀ·u)
v − sᵀ·u = ⌈q/2⌋·m + (eᵀ·y + e₂ − sᵀ·e₁) + sıkıştırma hataları
```
Parantez içi `q/4`'ü aşmadıkça `m' = m`. Aşma olasılığı FIPS 203'e göre `2^-164,8`'dir. Bozuk `ct_M` hata vermez,
`SHAKE256(z || ct_M)` ile ilgisiz bir sır üretir (örtük ret); mesaj katmanındaki bağlama değeri bunu yakalar.

Kod: `kem.rs` → `expand`, `encapsulate_with`, `decapsulate`, `combine`. ML-KEM ve SHA-3 `libcrux`, X25519 `x25519-dalek`.
Referans: `reference.py` → `ml_kem_*`, `ntt`, `x25519`, `xwing_*`

## 3. Şifreli mesaj

Saklanan veri, dosya, dışa aktarılan anahtarlık ve oturum mesajı **tek** biçimi kullanır:

```
hdr = sürüm[1]=1 || kip[1] || kimlik[8]
mesaj = hdr || tuz || C[32] || c_0 || c_1 || ... || c_n

K[32] || C[32] = KDF(S, tuz, "message", hdr || context)
c_i   = AES-256-GCM(K, nonce_i, m_i, aad = boş)          |m_i| = 65536, i < n
nonce_i = 0x000000 || i[8, büyük uçlu] || (i = n ? 1 : 0)
```

| Kip | Ad | kimlik | tuz | Sır `S` | Toplam ek yük (tek parça) |
|---|---|---|---|---|---|
| 1 | `seal` | `id(pk)` | 24 rastgele bayt | `KDF(seed, "", "seal", "")` | 82 |
| 2 | `sealTo` | `id(pk)` | `ct` [1120] | X-Wing `ss` | 1178 |
| 3 | anahtarla dışa aktarma | 0 | 24 rastgele bayt | verilen 32 bayt | 82 |
| 4 | parolayla dışa aktarma | maliyet | 24 rastgele bayt | Argon2id(parola, tuz, gizli = boş, m, t, p = 1) | 82 |
| 7 | oturum | sıra no | yok | mesaj anahtarı `MK_i` | 58 |
| 8 | parola + cihaz anahtarıyla dışa aktarma | maliyet | 24 rastgele bayt | Argon2id(parola, tuz, gizli = `D`[32], m, t, p = 1) | 82 |

Kip 5 ve 6 el sıkışma iletileridir (bölüm 5) ve bu gövdeyi taşımaz.

Maliyet `m[4, KiB] || t[4]` büyük uçludur; şu an `m = 262144` (256 MiB), `t = 4`. Sıfır, ilk sürümün `64 MiB, t = 3`
ayarı demektir. Açarken `m ≤ 1 GiB` ve `t ≤ 16` aranır. Maliyet `hdr` içinde olduğu için anahtara karışır; düşürülürse
dosya açılmaz.

Kip 8'de `D ←$ {0,1}^256` bilinmeden parola denemek sonuç vermez: her deneme ayrıca `D`'yi, yani `2^256` olasılığı
bulmayı gerektirir. `D` ele geçerse güvenlik kip 4'e iner. Parolanın `H` bitlik belirsizliği varsa kip 4'te beklenen iş
`2^(H−1)` Argon2id hesabıdır; ayarı ağırlaştırmak bunu sabit bir çarpanla artırır, zayıf parolayı güçlü yapmaz.

Anahtarlık: her anahtar tek bir `seed ←$ {0,1}^256` ile belirlenir; X-Wing sırrı `KDF(seed, "", "kem", "")`.

**Tasarım gerekçeleri**
- *Nonce tekrarı yok:* `K` her mesajda farklıdır, mesaj içinde `(i, son)` tekrar etmez. Rastgele nonce kullanılmaz.
- *Parça oynama:* yer değiştirme `i`'yi, sondan kesme `son` bayrağını bozar. `i > 0` iken boş son parça reddedilir;
  böylece bir düz metnin tek geçerli parçalanışı vardır.
- *AAD boş:* `hdr` ve `context` anahtarın içine girer. `hdr` sabit uzunlukta olduğundan `hdr || context` tek türlüdür.
- *Bağlama (`C`):* AES-GCM tek başına anahtara bağlı değildir; iki anahtarla da açılan şifreli metin üretilebilir. `C`
  bunu engeller: iki farklı `(S, tuz, hdr, context)` için aynı `C`, HMAC-SHA-256 üzerinde çakışma gerektirir (≈ `2^128`).
  Not: HMAC, 64 bayttan uzun ya da sonu sıfırla farklılaşan anahtarları eşler. Tuz burada HMAC anahtarıdır; uzunluğu
  kipe göre sabit ve `hdr` ile bağlı olduğundan aynı kip içinde bu eşleşme oluşmaz.

Kod: `message.rs` → `header`, `Chunks::new`, `Chunks::nonce`, `Chunks::seal`, `Chunks::open`, `begin`;
`keyring.rs` → `Key::new`, `message_secret`, `Wrapping::secret`, `stretch`

## 4. Sayısal sınırlar

`Q` mesaj sayısı, `σ` bir mesajdaki 16 baytlık blok sayısı.

| Olay | Üst sınır | Örnek |
|---|---|---|
| Tuz çakışması (`K` tekrarı) | `Q² / 2^193` | `Q = 2^64` → `2^-65` |
| Bir parçada etiket sahteleme, deneme başına | `≈ 4097 / 2^128` | `2^-116` |
| AES'in rastgele fonksiyondan ayrılması, mesaj başına | `σ² / 2^129` | 64 GiB → `2^-65` |
| ML-KEM çözme hatası | `2^-164,8` | mesaj başına |
| Parça sayacı | `2^64` parça | pratikte erişilmez |
| Kimlik çakışması | `n² / 2^65` | güvenliği etkilemez, yalnız arama anahtarıdır |

Kuantum tarafında: AES-256 ve 256 bitlik sırlar Grover'a karşı en az 128 bit düzeyinde kalır. ML-KEM-768 NIST kategori 3'tür.
X25519 kuantum saldırgana karşı katkı vermez.

## 5. Oturum

Uzun ömürlü anahtarlar `(sk_A, pk_A)`, `(sk_B, pk_B)`; taraflar birbirinin `pk` değerini önceden bilir.

```
A:  (ct₁, ss₁) = Encaps(pk_B),  (sk_e, pk_e) = KeyGen()
A→B hello = 0x01 0x05 || id(pk_B) || ct₁ || pk_e

B:  ss₁ = Decaps(sk_B, ct₁),  (ct₂, ss₂) = Encaps(pk_e),  (ct₃, ss₃) = Encaps(pk_A)
    body = 0x01 0x06 || id(pk_A) || ct₂ || ct₃

    T = H(pk_A || pk_B || hello || body)
    CK_AB || CK_BA || X || V = KDF(ss₁ || ss₂ || ss₃, T, "session", "")      her biri 32 bayt

B→A reply = body || V
A:  aynı değerleri hesaplar, V'yi sabit zamanda karşılaştırır.
```

Mandal, her yön için ayrı:
```
CK_{i+1} || MK_i = KDF(CK_i, "", "ratchet", "")          sonra CK_i ve MK_i silinir
mesaj_i = kip 7, kimlik = i, S = MK_i
psk(etiket) = KDF(X, "", "psk", etiket)
```

**Hedeflenen özellikler ve dayanakları (ispat taslağı düzeyinde)**

| Özellik | Gerekçe |
|---|---|
| B'nin kimliği | `ss₁` yalnız `sk_B` ile bulunur; `V` bunu kanıtlar |
| A'nın kimliği | `ss₃` yalnız `sk_A` ile bulunur; B bunu A'nın ilk geçerli mesajında görür |
| İleriye dönük gizlilik | `ss₂` tek kullanımlık `sk_e`'ye bağlıdır; `sk_A` ve `sk_B` sonradan çalınsa da bulunamaz |
| Oturum içi geçmiş | `CK_{i+1}`'den `CK_i`'ye dönmek HMAC'i tersine çevirmeyi gerektirir |
| Kimlik karıştırma | `T` iki açık anahtarı ve bütün iletileri bağlar; parçalar sabit uzunluktadır |
| Yansıtma | Yönler ayrı zincir kullanır |

"Zamanda geri gitmeden çözülemez" fikrinin karşılığı üçüncü ve dördüncü satırdır. Süre değil silme koruma sağlar: anahtar
her mesajda ilerlediği için zaman dilimi beklenmez.

**Bilinen sınırlar**
- Protokol için biçimsel model (ProVerif/Tamarin) **yoktur**; tablo ispat değil iddiadır.
- `CK_i` çalınırsa o yöndeki **sonraki** mesajlar okunur. Yalnız yeni el sıkışma iyileştirir (`needsRekey`, 120 sn).
- `hello` tekrar gönderilebilir; B hesap yapar ve yanıt verir ama saldırgan oturumu tamamlayamaz.
- Atlanan mesajların anahtarları (en çok 1024) mesaj gelene ya da oturum bitene kadar bellekte kalır.
- B'nin ilk `receive` öncesi gönderdikleri yalnız gerçek A tarafından okunabilir, fakat B henüz A'nın orada olduğunu bilmez.

Kod: `session.rs` → `Handshake::start`, `Handshake::finish`, `Session::accept`, `Session::new`, `Session::receive`, `advance`
Referans: `reference.py` → `Responder`

## 6. İnceleme için önerilen sıra

1. `crypto.rs` (37 satır): etiket ayrımı.
2. `kem.rs`: `combine` ve `expand` taslakla karşılaştırılır.
3. `message.rs`: `nonce`, `take_full`, `begin`.
4. `keyring.rs`: hangi sırrın hangi kipte kullanıldığı.
5. `session.rs`: `T`'nin sırası iki tarafta aynı mı, `receive` başarısız olunca durum değişiyor mu.

Özellikle sorgulanmaya değer noktalar:
- HKDF'de tuz olarak herkese açık ve saldırganın seçebildiği `ct` (kip 2) ile `T` kullanılması.
- `C`'nin `K` ile aynı HKDF çağrısından çıkması (çıktı blokları PRF varsayımıyla bağımsızdır).
- `ss₁ || ss₂ || ss₃`'ten yalnız biri gizliyken HKDF-Extract'ın PRF gibi davranması varsayımı.

## 7. Doğrulamayı çalıştırmak

```
cd tests
../.venv/Scripts/python -m unittest -v test_math        (Linux/macOS: ../.venv/bin/python)
```
Sınananlar: resmî X-Wing vektörleri, anahtarlığın açılması, referansın kütüphane mesajını ve kütüphanenin referans mesajını
açması, referansın B rolünde kütüphaneyle oturum kurması.

## Kaynaklar
- FIPS 203 (ML-KEM), FIPS 202 (SHA-3), RFC 5869 (HKDF), RFC 7748 (X25519), RFC 9106 (Argon2), NIST SP 800-38D (GCM)
- X-Wing: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
