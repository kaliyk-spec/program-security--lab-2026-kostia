# Secure Vault Service — модуль Identity (реалізація)

Реалізація механізмів **ідентифікації та автентифікації** (ЛР №4, п.19) за
`docs/internal_spec/Identity/business_logic.md`, `project_policy.md` і `security_policy.md`.

## Шари (рішення `SecureVault.sln`)

| Проєкт | Призначення |
| --- | --- |
| `SecureVault.SharedKernel` | Базові абстракції (`AEntity`, `AValueObject`, `AEntityIdVO`, `ADomainEvent`, `AVaultServiceException`). |
| `SecureVault.Identity.Domain` | VO, сутність `UserAccount`, доменні політики, події, контракти (`IPasswordHasher`, `ITokenService`, `ITotpVerifier`, `IUserRepository`), винятки `SVS.IDN.*`. Без зовнішніх залежностей. |
| `SecureVault.Identity.Application` | CQRS-сценарії: `RegisterUserUC`, `LoginUC`, `RefreshTokenUC`, `LogoutUC`, `EnableMfaUC`, `LockAccountUC`; політика складності пароля. |
| `SecureVault.Identity.Infrastructure` | Argon2id (`Argon2idPasswordHasher`), AES-256-GCM захист TOTP-секрету, TOTP (Otp.NET), JWT RS256 (`JwtTokenService`), репозиторій у пам'яті, аудит, реєстрація DI. |
| `SecureVault.Identity.Api` | Web API: контролери, JWT-автентифікація, єдина обробка помилок. |
| `SecureVault.Identity.Tests` | Unit-тести (xUnit + FluentAssertions). |

> Внутрішні шари не залежать від зовнішніх; Domain не має інфраструктурних залежностей
> (project_policy, анти-патерн 2).

## Збірка та запуск

Потрібен **.NET 8 SDK**. З кореня репозиторію:

```bash
dotnet restore SecureVault.sln
dotnet build SecureVault.sln
dotnet test SecureVault.sln                     # unit-тести
dotnet run --project src/SecureVault.Identity.Api
```

API підніметься на `http://localhost:5080`. Приклади запитів — у
`src/SecureVault.Identity.Api/SecureVault.Identity.Api.http` (HTTP-клієнт Rider).

## Ендпоінти

| Метод | Шлях | Доступ | Призначення |
| --- | --- | --- | --- |
| POST | `/api/auth/register` | анонімно | реєстрація (роль завжди User) |
| POST | `/api/auth/login` | анонімно | вхід → access + refresh |
| POST | `/api/auth/refresh` | анонімно (refresh-токен) | ротація сеансу |
| POST | `/api/auth/logout` | JWT | відкликання refresh-токена |
| POST | `/api/auth/mfa/enable` | JWT | увімкнути TOTP (повертає секрет) |
| GET | `/api/auth/me` | JWT | поточний користувач |
| POST | `/api/admin/users/{id}/lock` | JWT + роль Administrator | блокування облікового запису |
| GET | `/api/license` | JWT + роль Administrator | стан ліцензії та використані місця |

## Відповідність вимогам безпеки

- Паролі — лише Argon2id з унікальною сіллю (SP-7.2.4); складність — мін. 12 + список поширених.
- Однакова помилка входу для неіснуючого користувача та невірного пароля (SP-7.2.6, T-18).
- Ідентичність — лише з перевіреного контексту JWT (SP-7.3.2, T-22); роль не приймається від клієнта (T-20).
- JWT RS256, перевірка підпису/видавця/аудиторії/строку; `alg=none` відхиляється (SP-7.2.2, T-09).
- Refresh-токени — лише хеш, одноразові з ротацією та відкликанням (SP-7.2.3); блокування скидає всі токени (T-21).
- Секрет TOTP зберігається зашифрованим AES-256-GCM.
- Клієнту повертається лише код `SVS.*` і загальне повідомлення (SP-7.7.1).

## Ліцензування

Без ліцензії сервер працює в редакції **Community** (до 5 облікових записів). Для **Pro** вкажіть
`Licensing__LicensePath` (поруч має лежати `license.sig`); змінена або чужа ліцензія зупиняє старт
(`SVS.INF.10`). Деталі — `docs/internal_spec/licensing_strategy.md`, видача — `tools/licensing/issue-license.ps1`.

## Обмеження демонстрації

- Сховище користувачів і refresh-токенів — **у пам'яті**; контракти збігаються з майбутньою EF Core-реалізацією, тож заміна не впливає на Application/Domain.
- Ключ підпису JWT і запасний майстер-ключ генеруються під час запуску (після перезапуску раніше видані токени недійсні). У продакшні — зі сховища ключів (SP-6.3).
- Роль Administrator призначається поза публічним API (SP-7.3.6); для перевірки адмін-ендпоінта потрібен обліковий запис з цією роллю.
