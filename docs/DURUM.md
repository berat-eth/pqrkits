# Durum

Sürüm 0.1.0, 24.12.2026. Hiçbir paket yayınlanmadı. `pqrkit` geçici addır.

| Faz | Konu | Durum |
|---|---|---|
| 0 | Belirtim ve tehdit modeli | Tamam: `MATEMATIK.md`, `SECURITY.md` |
| 1 | X-Wing, HKDF, AES-GCM | Tamam: resmî vektörler ve iki bağımsız uygulamayla uyumlu |
| 2 | Şifrele / çöz | Tamam |
| 3 | Anahtarlık ve yenileme | Tamam |
| 4 | Büyük dosyalar | Tamam |
| 5 | Oturum | Kod ve testler tamam, **biçimsel doğrulama yok**; deneysel |
| 6 | Node.js | Tamam: yalnız Windows x64'te denendi. Fastify için ayrı eklenti gerekmedi |
| 7 | Python | Tamam: yalnız Windows x64'te denendi |
| 8 | Ana anahtar saklama | 32 baytlık anahtar arayüzü tamam; gerçek KMS ve TPM ile **denenmedi** |
| 8b | Cihaza bağlama | Tamam: Windows DPAPI ve kurtarma dosyası. İkinci bir hesap ya da bilgisayarda **denenmedi**; TPM ve Linux desteği yok |
| 9 | Servis | Tamam; TLS yok, yalnız yerel makine |
| 10 | WireGuard anahtarı | Fonksiyon tamam; gerçek WireGuard ile **denenmedi** |
| 11 | Sağlamlaştırma | Kısmi: rastgele girdi testi ve bağımlılık taraması var. Kapsamlı fuzz, Miri ve sabit zaman ölçümü **yapılmadı** |
| 12 | Matematiksel inceleme | **Proje sahibinde**: `MATEMATIK.md` |
| 13 | Yayın | Bekliyor: kalıcı ad, hesaplar, inceleme |

## Verilen kararlar

| Karar | Gerekçe |
|---|---|
| Tek mesaj biçimi | Dosya, alan, oturum ve dışa aktarma aynı kodu kullanır; diller arasında uyumsuzluk çıkmaz |
| Kripto yalnız Rust çekirdeğinde | Node, Python ve servis ince kabuktur |
| ML-KEM için `libcrux` | Saf Rust, biçimsel doğrulama çalışması var; bağımsız denetimi bulunamadı, sürümü 0.0.x |
| KMS/TPM için sağlayıcı kodu yok | 32 baytlık anahtar her sağlayıcıyla çalışır |
| Bağlam ve başlık anahtara karışır | Ayrı AAD kodu gerekmez, yanlış bağlam yanlış anahtar gibi davranır |
| Cihaz parmak izi yerine rastgele cihaz anahtarı | Parmak izi gizli değildir ve donanım değişince kaybolur |
| Argon2id 256 MiB, 4 tur; maliyet dosyada yazılı | Deneme başına yaklaşık 5,6 kat süre, 4 kat bellek; ileride artırmak eskileri bozmaz |
| `needsRekey` yalnız bildirir | İletişim kütüphane yüzünden kesilmez |
| Kodda açıklama yok | Proje sahibinin tercihi; açıklamalar `docs` klasöründe |

## Bağımlılık taraması (24.12.2026)
`cargo audit` ve `npm audit`: bilinen açık yok. Bir uyarı: `proc-macro-error2` artık geliştirilmiyor
(RUSTSEC-2026-0173); kilit dosyasında dolaylı olarak geçiyor, Windows derlemesine girmiyor.
