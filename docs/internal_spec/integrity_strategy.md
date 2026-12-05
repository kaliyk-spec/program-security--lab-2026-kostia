
# Integrity & Authenticity Strategy — Secure Vault Service

| | |
| --- | --- |
| Назва | Стратегія контролю цілісності та автентичності — `Secure Vault Service` |
| Версія | 0.3.0 |
| Статус | Implemented (I-1…I-5, I-7, I-11); I-6, I-8 — частково; I-9 — заплановано |
| Класифікація | Internal |
| Останнє оновлення | 2026-12-03 |
| Власник | Kostia (Developer / Project Owner) |
| Пов'язані документи | `docs/policy/security_policy.md` (SP-4.5, SP-4.6, SP-6.2, SP-6.4, SP-7.2.2–7.2.3, SP-7.4, SP-7.5.3, SP-7.6.3), `docs/internal_spec/threat_model.md`, `docs/internal_spec/Vault/crypto_strategy.md`, `docs/internal_spec/Vault/business_logic.md`, `docs/internal_spec/Identity/business_logic.md` |

> Документ визначає, які дані потребують контролю цілісності / автентичності, яким механізмом, де зберігається еталон чи ключ, коли виконується перевірка і як система реагує на невдачу. Шифрування вмісту секретів деталізовано в `crypto_strategy.md` і тут лише посилається. У разі розбіжності пріоритет має `security_policy.md`.

## 1. Модель порушника для цілісності

Головний порушник — **A5** (прямий доступ на запис до БД або бекапу) та **A7** (зміна конфігурації середовища). Він може змінити і дані, і будь-який хеш, збережений поруч із ними. Тому:

- **звичайний хеш** застосовується лише там, де еталон зберігається поза досяжністю порушника або де хеш виконує роль одностороннього перетворення секрету (токени);
- для даних у БД, які порушник може переписати, — **HMAC** або **AEAD** з ключем, якого в БД немає;
- для артефактів, які перевіряє сторона без спільного секрету (користувач CLI), — **цифровий підпис**.

## 2. Класифікація даних і обраний механізм

| # | Дані / компонент | Потрібно | Механізм | Загрози |
| --- | --- | --- | --- | --- |
| I-1 | Вміст секрету + DEK | Цілісність + автентичність + конфіденційність | AES-256-GCM, AAD = `SecretId ‖ OwnerId` (envelope, див. `crypto_strategy.md`) | T-30, T-36, T-37 |
| I-2 | Метадані секрету: `OwnerId`, `Status`, `ExpiresAtUtc`, `KeyVersion` | Цілісність + автентичність | **HMAC-SHA256** запису (`IntegrityMac`) | T-36, T-35 |
| I-3 | Журнал аудиту | Цілісність + автентичність + виявлення видалення | **HMAC-ланцюжок**: `Mac_n = HMAC(K, Mac_{n-1} ‖ запис_n)`, `Sequence` без пропусків | T-40, T-02 |
| I-4 | Обліковий запис Identity: `UserId`, `Username`, `Role`, `IsLocked`, `PasswordHash`, `TotpEnabled` | Цілісність + автентичність | **HMAC-SHA256** запису (`IntegrityMac`) | T-43, T-20 |
| I-5 | Refresh-токен (зберігання) | Цілісність еталону, необоротність | **SHA-256** (токен — 256 біт CSPRNG, тому сіль / повільний хеш не потрібні) | T-01 |
| I-6 | Access-токен (JWT) | Автентичність видавця | **Цифровий підпис RS256** (SP-7.2.2; `ValidAlgorithms` = лише RS256) | T-09 |
| I-7 | Майстер-ключ, отриманий із Key Store | Автентичність джерела ключа | **KCV** — `HMAC(HKDF(master,"SVS.KeyCheck.v{N}"), "SVS.KeyCheck")`, 16 байт | T-05 |
| I-8 | Релізи CLI / сервера, оновлення | Цілісність + автентичність походження | **SHA-256** пакетів у маніфесті, маніфест підписаний **RSA-PSS** (`SignedReleaseManifestVerifier`); `SHA256SUMS` + attestation (Sigstore) | T-07 |
| I-9 | NuGet-залежності | Цілісність | **SHA-512** content hash у `packages.lock.json`, `--locked-mode` у CI | T-07 |
| I-11 | Файл ліцензії `license.json` | Автентичність видавця + цілісність умов | **Цифровий підпис RSA-PSS / SHA-256**, RSA-3072 (`license.sig`); див. `licensing_strategy.md` | T-07 |
| I-10 | Технічні журнали, метадані без безпекового значення (`Name`, `CreatedAtUtc`) | Лише контроль випадкових змін | Без криптографічного контролю (засоби СКБД / ФС) | — |

**Не застосовується:** CRC / контрольні суми без ключа для I-1…I-4 (порушник перерахує); власні схеми «хеш + шифрування»; один ключ для кількох призначень.

## 3. Ключі та еталонні значення

Усі ключі HMAC — похідні від версіонованого майстер-ключа через **HKDF-SHA256** з окремим `info` (розділення призначень, SP-7.4). У БД зберігається лише номер версії ключа, сам ключ — ніколи.

| # | Ключ / еталон | Похідний `info` | Де зберігається | Версіонування |
| --- | --- | --- | --- | --- |
| I-1 | KEK | `SVS.Vault.KEK.v{N}` | лише пам'ять процесу | `KeyVersion` у записі |
| I-2 | `K_record` | `SVS.Vault.RecordMac.v{N}` | лише пам'ять процесу | `MacKeyVersion` у записі |
| I-3 | `K_audit` | `SVS.Audit.Chain.v{N}` | лише пам'ять процесу | `MacKeyVersion` у записі; контрольна точка голови ланцюжка — у технічному журналі (поза БД) |
| I-4 | `K_account` | `SVS.Identity.AccountMac.v{N}` (від `SecureVault:MasterKey`, v1) | лише пам'ять процесу | `MacKeyVersion` у записі |
| I-5 | SHA-256 токена | — | БД (`RefreshTokenHash`) | — |
| I-6 | Закритий ключ RS256 | окремий ключ (не HKDF) | пам'ять процесу (`JwtKeyProvider`); у продакшні — Key Vault | `kid` у заголовку JWT (заплановано) |
| I-7 | KCV | `SVS.KeyCheck.v{N}` | конфігурація `Crypto:KeyCheckValues:{N}` (не секрет) | на версію |
| I-8 | `SHA256SUMS`, attestation; закритий ключ релізів | — | GitHub Releases / Sigstore; секрет CI | на реліз |
| I-11 | Закритий ключ ліцензій (відкритий — `TrustedKeys`) | окремий ключ (не HKDF) | офлайн у розробника, не в репозиторії | новий ключ — новий реліз |

**Канонічне подання** для HMAC: мітка домену + кожне поле з 4-байтовим префіксом довжини (big-endian), дати — `DateTime.Ticks` UTC, GUID — 16 байт. Це унеможливлює неоднозначність склеювання полів.

## 4. Момент перевірки та реакція на невдачу

| # | Коли перевіряється | Реакція при невдачі |
| --- | --- | --- |
| I-1 | `GetSecretAQ` — перед поверненням даних (тег GCM) | Дані не повертаються; `SVS.INF.10 IntegrityViolation`; запис аудиту `Result = Denied`, `ReasonCode = SVS.INF.10`; клієнту — загальна помилка |
| I-2 | Кожне завантаження `SecretItem` з репозиторію (`GetById`, `List*`, `Count*`), **до** доменних політик; перерахунок при кожному `Add` / `Update` | Запис недійсний: операцію відхилено (fail securely, SP-4.5), `SVS.INF.10`, аудит `Denied`; список відхиляється повністю, якщо підроблено хоч один рядок |
| I-3 | Додавання: обчислення від голови ланцюжка. Повна перевірка — фонова задача `VerifyAuditChainAC` (щодоби) і перед експортом аудиту | Фіксується перший зламаний `Sequence`; алерт власнику; інцидент за SP-9; запис не «виправляється» автоматично |
| I-4 | Кожне завантаження облікового запису (вхід, перевірка блокування на кожен запит, видача токенів, `AccessGuard` у Vault) | Вхід / запит відхиляється, токени не видаються; API: HTTP 500 + `SVS.INF.10` без деталей, `LogCritical`; Vault: аудит `Denied` |
| I-5 | `RefreshTokenUC` — пошук за хешем, порівняння сталим часом | Відмова; повторне використання відкликаного токена → відкликання всіх токенів користувача |
| I-6 | Кожен запит (middleware автентифікації) | `401`, без деталей |
| I-7 | Старт застосунку, для кожної допустимої версії ключа | Застосунок **не стартує** (SP-6.4, SP-7.4.6) |
| I-8 | Перед встановленням оновлення (`SignedReleaseManifestVerifier`); користувач — `sha256sum -c`, `gh attestation verify` | Оновлення відхилено (`SVS.INF.10` / `SVS.INF.32` при відкаті версії); повідомити через `SECURITY.md` |
| I-9 | `dotnet restore --locked-mode` у CI | Збірка падає |
| I-11 | Старт сервера (`IdentityInfrastructureModule.LoadLicense`) | Застосунок **не стартує**, `SVS.INF.10` (`License`) |

Загальні правила: порівняння MAC / хешів — лише `CryptographicOperations.FixedTimeEquals`; помилка перевірки ніколи не розкриває очікуване значення; ключі обнуляються після використання. `IntegrityViolationException` успадковує `AVaultServiceException`, тому сценарії Application обробляють її як будь-яку відмову (відмова + аудит) без залежності від Infrastructure.

## 5. Ротація

Нова версія майстер-ключа → нові похідні ключі. I-2, I-4 перераховуються фоновою командою разом із `RewrapDataKeysAC`. I-3 **не перераховується**: старі записи перевіряються ключем своєї `MacKeyVersion`, тому версія виводиться з Key Store, доки в ланцюжку є записи цієї версії.

## 6. Залишкові ризики

- **Відкат рядка.** HMAC запису (I-2, I-4) не виявляє заміну рядка на його ж старішу валідну версію. Компенсація: факт відкликання / блокування фіксується в I-3, а `VerifyAuditChainAC` звіряє поточні статуси з останньою подією аудиту.
- **Обрізання хвоста аудиту** виявляється лише відносно останньої контрольної точки голови ланцюжка в технічному журналі (кожні 100 записів і щогодини).
- Порушник із доступом до пам'яті процесу (A8) отримує похідні ключі — поза межами захисту (T-51).

## 7. Реалізація

| Компонент | Файл |
| --- | --- |
| HKDF-розділення ключів | `src/Infrastructure/Cryptography/Integrity/IntegrityKeyDerivation.cs` |
| Канонічне кодування | `src/Infrastructure/Cryptography/Integrity/CanonicalEncoder.cs` |
| I-1 AES-256-GCM envelope | `src/Infrastructure/Cryptography/AesGcmEnvelopeCipher.cs`, `VaultCryptoProvider.cs` |
| I-2 HMAC метаданих секрету | `Cryptography/Integrity/SecretRecordIntegrity.cs` → **`Persistence/IntegrityProtectedSecretRepository.cs`** (`ISecretRepository`) |
| I-3 HMAC-ланцюжок аудиту (покриває й `ReasonCode`, мітка `SVS.Audit.Entry.v2`) | `Cryptography/Integrity/AuditChainIntegrity.cs` → **`Persistence/HmacChainedAuditLogRepository.cs`** (`IVaultAuditLogRepository`, `Checkpoint()`, `VerifyChain()`) |
| I-4 HMAC облікового запису | `Cryptography/Integrity/AccountRecordIntegrity.cs` → **`Persistence/IntegrityProtectedUserRepository.cs`** (`IUserRepository`), підключено в `IdentityInfrastructureModule` через `StaticMasterKeyStore` |
| I-5 Хеш refresh-токена | `Identity.Infrastructure/Security/JwtTokenService.cs` (SHA-256), еталон — `Cryptography/Integrity/RefreshTokenHasher.cs` |
| I-6 Підпис JWT | `Identity.Infrastructure/Security/JwtKeyProvider.cs`, `Identity.Api/Program.cs` |
| I-7 KCV / завантаження ключа | `src/Infrastructure/Cryptography/KeyCheckValue.cs`, `EnvironmentMasterKeyStore.cs` |
| Реакція API на I-4 | `Identity.Api/Middleware/ExceptionHandlingMiddleware.cs` |

Таблиці `SecretTable`, `AccountTable`, `AuditTable` — замінники таблиць БД у пам'яті; репозиторії реалізують ті самі доменні контракти, що й майбутня EF Core-реалізація. I-8, I-9 реалізуються разом із CI-конфігурацією (окремі задачі).

## 8. Перевірка

| Сценарій | Очікувано | Тест |
| --- | --- | --- |
| Штатне збереження / читання; ланцюжок аудиту з контрольною точкою | Успіх | `Integrity/SecretTamperingScenariosTests.Untouched_*` |
| `REVOKED → ACTIVE` у БД | `SVS.INF.10` (SecretRecord), аудит `Denied` | `RevokedSecret_ReactivatedInDb_*` |
| Зміна власника / строку дії / `KeyVersion` у БД | `SVS.INF.10` (SecretRecord) | `ProtectedMetadata_ChangedInDb_IsDetected` |
| Підроблений MAC, обчислений без серверного ключа | Відмова | `Forged_MacComputedWithoutServerKey_IsRejected` |
| Зміна 1 байта шифротексту | `SVS.INF.10` (SecretPayload), відкритий текст не повертається | `CiphertextByte_ChangedInDb_*` |
| Самопризначення `Administrator`, розблокування, заміна хешу пароля, вимкнення MFA | `SVS.INF.10` (AccountRecord) | `Integrity/AccountAndAuditTamperingScenariosTests.Account_*` |
| Видалення / переписування / обрізання записів аудиту | `SVS.INF.10` (AuditChain), перший зламаний `Sequence` | `Audit_*` |

Властивості примітивів (лавинний ефект SHA-256, залежність HMAC-SHA256 від повідомлення та кожного біта ключа, відмова AES-256-GCM при зміні шифротексту) — `Cryptography/IntegrityPrimitivesTests`; значення виводяться у вивід тесту. Модульні тести механізмів — `tests/Infrastructure.Tests/Cryptography/*`. Запуск: `dotnet test SecureVault.sln`.
