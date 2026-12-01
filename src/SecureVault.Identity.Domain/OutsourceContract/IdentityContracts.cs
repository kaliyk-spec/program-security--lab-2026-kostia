using SecureVault.Identity.Domain.Entity;
using SecureVault.Identity.Domain.ValueObject;

namespace SecureVault.Identity.Domain.OutsourceContract;

/// <summary>
/// Абстракція спеціалізованого хешування паролів (Argon2id). Реалізується в Infrastructure.
/// </summary>
public interface IPasswordHasher
{
    /// <summary>Обчислити хеш пароля (із власною сіллю та параметрами).</summary>
    string Hash(string password);

    /// <summary>Перевірити пароль проти збереженого хешу (стала за часом перевірка).</summary>
    bool Verify(string password, string encodedHash);
}

/// <summary>Абстракція перевірки одноразових кодів TOTP (RFC 6238).</summary>
public interface ITotpVerifier
{
    /// <summary>Згенерувати новий секрет TOTP (base32) при вмиканні MFA.</summary>
    string GenerateSecret();

    /// <summary>Перевірити код проти секрету з урахуванням часового вікна.</summary>
    bool Verify(string secretBase32, string code);
}

/// <summary>Контракт персистенсу облікових записів.</summary>
public interface IUserRepository
{
    Task<UserAccount?> GetByUsernameAsync(UsernameVO username, CancellationToken ct = default);

    Task<UserAccount?> GetByIdAsync(UserIdVO id, CancellationToken ct = default);

    Task<bool> ExistsByUsernameAsync(UsernameVO username, CancellationToken ct = default);

    Task AddAsync(UserAccount account, CancellationToken ct = default);

    Task UpdateAsync(UserAccount account, CancellationToken ct = default);
}

/// <summary>Пара токенів, виданих після успішної автентифікації.</summary>
public sealed record TokenPair(
    string AccessToken,
    DateTime AccessExpiresAtUtc,
    string RefreshToken,
    DateTime RefreshExpiresAtUtc);

/// <summary>
/// Абстракція керування токенами сеансу: видача access- і refresh-токенів,
/// перевірка та відкликання refresh-токенів (SP-7.2.1–7.2.3).
/// </summary>
public interface ITokenService
{
    /// <summary>Видати нову пару токенів для автентифікованого користувача.</summary>
    TokenPair Issue(UserAccount account);

    /// <summary>Повернути ідентифікатор користувача, якщо refresh-токен дійсний; інакше null.</summary>
    UserIdVO? ValidateRefreshToken(string refreshToken);

    /// <summary>Відкликати один refresh-токен (вихід).</summary>
    void Revoke(string refreshToken);

    /// <summary>Відкликати всі refresh-токени користувача (зміна пароля, блокування).</summary>
    void RevokeAllForUser(UserIdVO userId);
}
