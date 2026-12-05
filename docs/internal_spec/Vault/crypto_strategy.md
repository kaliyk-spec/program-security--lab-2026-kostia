
# Cryptographic Protection Strategy — Secure Vault Service

| | |
| --- | --- |
| Назва | Стратегія симетричного криптографічного захисту — `Secure Vault Service` |
| Версія | 0.1.0 |
| Статус | Draft |
| Класифікація | Internal |
| Останнє оновлення | 2026-11-06 |
| Власник | Kostia (Developer / Project Owner) |
| Пов'язані документи | `docs/policy/security_policy.md` (SP-6.3–6.5, SP-7.4, SP-8.7–8.8, SP-9.7), `docs/internal_spec/threat_model.md`, `docs/internal_spec/Vault/business_logic.md`, `docs/internal_spec/integrity_strategy.md` (HMAC метаданих і аудиту, KCV) |

> Документ деталізує вимоги SP-7.4 до рівня, достатнього для реалізації `ICryptoProvider`. У разі розбіжності пріоритет має `security_policy.md`.

## 1. Що шифрується

| Дані | Чутливість | Захист | Обґрунтування |
| --- | :---: | --- | --- |
| Вміст секрету (`SecretItem` payload) | High | AES-256-GCM, envelope encryption (розд. 2) | Основний актив сервісу: паролі, токени, ключі інших систем. |
| Ключ даних (DEK) секрету | High | Зашифрований (wrapped) KEK, AES-256-GCM | Відкритий DEK = відкритий секрет. |
| Майстер-ключ | Critical | Не зберігається в БД; лише Key Store (розд. 4) | SP-6.3, T-52. |
| Паролі, refresh-токени (`Identity`) | High | **Не шифруються** — зберігається лише хеш | Сервісу не потрібне зворотне перетворення. |
| Метадані секретів (назва, власник, статус, дати), журнал аудиту | Medium | Не шифруються на рівні застосунку; захищені контролем доступу до БД і TLS | Потрібні для пошуку, фільтрації та задачі прострочення. Залишковий ризик — T-38. |

## 2. Алгоритм, режим, параметри

**Схема — envelope encryption (SP-7.4.4):**

```
masterKey(vN)  ──HKDF-SHA256(info="SVS.Vault.KEK.v{N}")──►  KEK(vN)
DEK            = RandomNumberGenerator(32 байти), новий для кожного шифрування payload
payloadCt,Tag  = AES-256-GCM(DEK,  nonce₁, plaintext, AAD_payload)
wrappedDek,Tag = AES-256-GCM(KEK,  nonce₂, DEK,       AAD_dek)
```

| Параметр | Значення |
| --- | --- |
| Примітив / режим | AES-256-GCM, `System.Security.Cryptography.AesGcm` (SP-7.4.1) |
| Ключі | DEK — 256 біт; KEK — 256 біт, похідний від майстер-ключа через HKDF-SHA256 (`HKDF.DeriveKey`) |
| Nonce | 96 біт (12 байт), `RandomNumberGenerator`, новий на кожну операцію шифрування (SP-7.4.2) |
| Тег | 128 біт (16 байт) |
| `AAD_payload` | `"SVS.Vault.payload.v1" ‖ SecretId ‖ OwnerId` (SP-7.4.3, T-37) |
| `AAD_dek` | `"SVS.Vault.dek.v1" ‖ SecretId ‖ KeyVersion` |
| Формат | `FormatVersion = 1`; поле `Algorithm = "AES-256-GCM"` для майбутньої заміни алгоритму |

**Чому так:**
- **GCM, а не CTR/CBC.** Без автентифікації шифротекст піддається модифікації: для AES-CTR за відомою парою «відкритий текст / шифротекст» без знання ключа можна отримати коректний шифротекст іншого повідомлення (XOR ключового потоку). GCM виявляє будь-яку зміну через тег.
- **Новий DEK на кожне шифрування** — кожен ключ даних використовується з одним nonce, тому ризик повторення nonce для DEK відсутній (T-30). Ліміт 2³² шифрувань на один KEK з випадковим nonce контролюється ротацією (розд. 5).
- **HKDF** розділяє призначення ключів: майстер-ключ ніколи не використовується безпосередньо для шифрування; нові призначення отримують окремий `info`.
- **Заборонено:** ECB; CBC/CTR без автентифікації; DES, 3DES, RC4; власні реалізації алгоритмів і режимів; детермінований або лічильниковий nonce без окремого обґрунтування.

## 3. Коли відбувається шифрування та розшифрування

| Операція | Момент | Компонент |
| --- | --- | --- |
| Шифрування | `StoreSecretAC`, `UpdateSecretPayloadAC` — до створення / зміни `EncryptedDataVO`, до збереження в БД. `SecretId` генерується **до** шифрування, бо входить в AAD. | `StoreSecretService` → `ICryptoProvider.Encrypt` |
| Розшифрування | Лише `GetSecretAQ`, **після** `AccessSecretDPolicy` та перевірки власника. | `AccessSecretService` → `ICryptoProvider.Decrypt` |
| Перешифрування DEK | Ротація KEK (розд. 5), фонова команда `RewrapDataKeysAC`; payload не розшифровується. | `Infrastructure` |

**Правила:**
- Розшифровані дані не використовуються й не повертаються до успішної перевірки тегу; помилка тегу → `SVS.INF.*` без деталей, запис в аудит, відмова (SP-4.5).
- Буфери з відкритим payload, DEK і KEK очищаються `CryptographicOperations.ZeroMemory` у `finally` (SP-7.4.5, T-31).
- Відкритий payload існує лише в межах запиту: не кешується, не логується, не потрапляє в доменні події (SP-7.7.2).

## 4. Зберігання ключів

| Ключ | Де | Хто має доступ |
| --- | --- | --- |
| Майстер-ключ (dev / test) | Змінна середовища `SVS_MASTER_KEY_V{N}` (Base64, 32 байти); окремий ключ для кожного середовища (SP-5.9) | Розробник локально |
| Майстер-ключ (prod) | Key Vault, секрет з версіями; доступ застосунку через managed identity | Застосунок (read), власник проєкту (admin) |
| KEK | Лише в пам'яті процесу, виводиться при старті | Процес застосунку |
| DEK | БД, тільки у wrapped-вигляді (поля `EncryptedDataVO`) | — |

- Конфігурація: `Crypto:ActiveKeyVersion` та `Crypto:KeyCheckValues:{N}` (KCV, I-7); при старті застосунок перевіряє наявність, довжину та KCV ключа кожної версії. Відсутній ключ → застосунок не стартує, резервного ключа немає (SP-6.4, SP-7.4.6, T-05, T-32).
- Ключі не потрапляють у код, `appsettings*.json`, Git, журнали, винятки та артефакти збірки (SP-4.9, T-52). Для `.env` — запис у `.gitignore`; у CI — secret scanning.

## 5. Ротація

| Ключ | Плановий період | Позапланово |
| --- | --- | --- |
| DEK | Автоматично при кожному `UpdateSecretPayloadAC` | — |
| Майстер-ключ / KEK | Раз на 12 місяців або при наближенні до 2³⁰ операцій wrap на версію | Негайно при підозрі на компрометацію (SP-9.7) |

**Порядок планової ротації:**
1. Згенерувати майстер-ключ `v(N+1)` (32 байти, CSPRNG) і додати в Key Store; `vN` лишається.
2. Перемкнути `Crypto:ActiveKeyVersion = N+1` — нові секрети шифруються новою версією; старі розшифровуються за `KeyVersion` запису (SP-6.5).
3. Запустити `RewrapDataKeysAC`: для кожного запису з `KeyVersion = N` розгорнути DEK ключем `vN` і загорнути ключем `v(N+1)`.
4. Перевірити, що записів з `KeyVersion = N` не лишилось; виключити `vN` з допустимих і видалити з Key Store.

**При компрометації майстер-ключа:** кроки 1–2 негайно; якщо можливий витік БД — замість rewrap виконується повне перешифрування payload з новими DEK (старі DEK вважаються розкритими); повідомлення користувачів (SP-9.7).

## 6. Формат `EncryptedDataVO`

| Поле | Розмір | Примітка |
| --- | --- | --- |
| `Ciphertext` | = розміру payload | Не порожній |
| `Nonce` | 12 байт | Замість 16-байтного IV (T-30) |
| `Tag` | 16 байт | |
| `WrappedDek` | 32 байти | DEK, зашифрований KEK |
| `DekNonce` | 12 байт | |
| `DekTag` | 16 байт | |
| `KeyVersion` | int > 0 | Версія майстер-ключа (SP-6.5) |
| `Algorithm` | рядок | `AES-256-GCM` |
| `FormatVersion` | int | `1` |

`ToString()` не розкриває жодного з полів (SP-7.7.2).

## 7. Контракти

```csharp
// Domain/Vault/OutsourceContract
public interface ICryptoProvider
{
    int ActiveKeyVersion { get; }
    EncryptedDataVO Encrypt(byte[] plaintext, SecretIdVO secretId, UserIdVO ownerId);
    byte[] Decrypt(EncryptedDataVO data, SecretIdVO secretId, UserIdVO ownerId); // викликач очищає буфер
    EncryptedDataVO RewrapDataKey(EncryptedDataVO data, SecretIdVO secretId);    // до ActiveKeyVersion
}

// Infrastructure/Cryptography
public interface IMasterKeyStore
{
    int ActiveKeyVersion { get; }
    ReadOnlySpan<byte> GetMasterKey(int keyVersion); // не знайдено → SVS.INF.*
}
```

| Компонент | Розташування | Роль |
| --- | --- | --- |
| `AesGcmEnvelopeCipher` | `src/Infrastructure/Cryptography` | Envelope AES-256-GCM: `Encrypt`, `Decrypt`, `RewrapDataKey` |
| `VaultCryptoProvider` | `src/Infrastructure/Cryptography` | Реалізація `ICryptoProvider` (адаптер до `EncryptedDataVO`) |
| `EnvironmentMasterKeyStore` + `HkdfIntegrityKeyProvider` | `src/Infrastructure/Cryptography` | Майстер-ключ зі змінних середовища, перевірка KCV, HKDF-ключі за призначенням |
| `SecretItem.RotateDataKey` | `Vault.Domain` | Приймає лише новий загорнутий DEK; зміна шифротексту вмісту → `SVS.VAULT.8` |
| `RewrapDataKeysUC` (`RewrapDataKeysAC`) | `Vault.Application` | Крок 3 ротації; дія аудиту `KeyRotated`, суб'єкт `SYSTEM` |
| `AesSecretProtector` | `Identity.Infrastructure` | Секрет TOTP: AES-256-GCM з HKDF-ключем `SVS.Identity.TotpSecret.v1`; без майстер-ключа застосунок не стартує |

> Після `RewrapDataKeysAC` змінюється `KeyVersion`, тому HMAC запису секрету (I-2, `integrity_strategy.md`) перераховується під час збереження.

## 8. Перевірка

- Round-trip шифрування / розшифрування; різні `Nonce` і `Ciphertext` для однакових вхідних даних (SP-8.8).
- Відмова розшифрування при: зміненому `Ciphertext` / `Tag` / `WrappedDek`; іншому `SecretId` або `OwnerId` в AAD; невідомій `KeyVersion` (SP-8.7).
- Ротація: запис зі старою `KeyVersion` читається до і після `RewrapDataKeysAC`.
- Старт без ключа активної версії завершується помилкою.
- Відсутність payload, DEK і ключів у журналах, винятках і доменних подіях.
