using SecureVault.Identity.Domain.Enum;
using SecureVault.Identity.Domain.Event;
using SecureVault.Identity.Domain.ValueObject;
using SecureVault.SharedKernel.Abstracts;

namespace SecureVault.Identity.Domain.Entity;

/// <summary>
/// Обліковий запис користувача (Aggregate Root модуля Identity).
/// </summary>
/// <remarks>
/// Invariants:
/// <list type="bullet">
/// <item><c>Id</c> та <c>Username</c> іммутабельні.</item>
/// <item>Нові записи створюються з роллю <c>User</c> та статусом <c>Active</c> (SP-7.3.6, T-20).</item>
/// <item>Зберігається лише хеш пароля; відкритий пароль ніколи не утримується (SP-7.2.4).</item>
/// <item>Секрет TOTP зберігається лише у зашифрованому вигляді.</item>
/// </list>
/// </remarks>
public sealed class UserAccount : AEntity
{
    /// <summary>Внутрішній ідентифікатор користувача.</summary>
    public UserIdVO Id { get; }

    /// <summary>Логін для входу.</summary>
    public UsernameVO Username { get; }

    /// <summary>Хеш пароля (Argon2id).</summary>
    public PasswordHashVO PasswordHash { get; private set; }

    /// <summary>Роль (RBAC).</summary>
    public UserRole Role { get; private set; }

    /// <summary>Стан облікового запису.</summary>
    public AccountStatus Status { get; private set; }

    /// <summary>Чи увімкнено другий фактор (TOTP).</summary>
    public bool MfaEnabled { get; private set; }

    /// <summary>Зашифрований секрет TOTP (null, якщо MFA вимкнено).</summary>
    public string? EncryptedTotpSecret { get; private set; }

    /// <summary>Час створення (UTC).</summary>
    public DateTime CreatedAtUtc { get; }

    private UserAccount(
        UserIdVO id,
        UsernameVO username,
        PasswordHashVO passwordHash,
        UserRole role,
        AccountStatus status,
        bool mfaEnabled,
        string? encryptedTotpSecret,
        DateTime createdAtUtc)
    {
        Id = id;
        Username = username;
        PasswordHash = passwordHash;
        Role = role;
        Status = status;
        MfaEnabled = mfaEnabled;
        EncryptedTotpSecret = encryptedTotpSecret;
        CreatedAtUtc = createdAtUtc;
    }

    /// <summary>Зареєструвати новий обліковий запис (роль User, статус Active).</summary>
    public static UserAccount Register(UsernameVO username, PasswordHashVO passwordHash)
    {
        var account = new UserAccount(
            UserIdVO.New(),
            username,
            passwordHash,
            UserRole.User,
            AccountStatus.Active,
            mfaEnabled: false,
            encryptedTotpSecret: null,
            DateTime.UtcNow);

        account.Raise(new UserRegisteredDE(account.Id, account.Username));
        return account;
    }

    /// <summary>Відтворити обліковий запис зі сховища (без доменних подій).</summary>
    public static UserAccount Restore(
        UserIdVO id,
        UsernameVO username,
        PasswordHashVO passwordHash,
        UserRole role,
        AccountStatus status,
        bool mfaEnabled,
        string? encryptedTotpSecret,
        DateTime createdAtUtc)
        => new(id, username, passwordHash, role, status, mfaEnabled, encryptedTotpSecret, createdAtUtc);

    /// <summary>Чи заблоковано обліковий запис.</summary>
    public bool IsLocked => Status == AccountStatus.Locked;

    /// <summary>Зафіксувати успішний вхід.</summary>
    public void RegisterSuccessfulLogin() => Raise(new UserLoggedInDE(Id));

    /// <summary>Змінити пароль (після підтвердження поточного — на рівні Use Case).</summary>
    public void ChangePassword(PasswordHashVO newHash)
    {
        PasswordHash = newHash;
        Raise(new PasswordChangedDE(Id));
    }

    /// <summary>Заблокувати обліковий запис (адміністративна дія).</summary>
    public void Lock(UserIdVO byAdministrator)
    {
        if (Status == AccountStatus.Locked)
        {
            return;
        }

        Status = AccountStatus.Locked;
        Raise(new AccountLockedDE(Id, byAdministrator));
    }

    /// <summary>Розблокувати обліковий запис (адміністративна дія).</summary>
    public void Unlock(UserIdVO byAdministrator)
    {
        if (Status == AccountStatus.Active)
        {
            return;
        }

        Status = AccountStatus.Active;
        Raise(new AccountUnlockedDE(Id, byAdministrator));
    }

    /// <summary>Увімкнути другий фактор, передавши зашифрований секрет TOTP.</summary>
    public void EnableMfa(string encryptedTotpSecret)
    {
        EncryptedTotpSecret = encryptedTotpSecret;
        MfaEnabled = true;
        Raise(new MfaEnabledDE(Id));
    }

    /// <summary>Вимкнути другий фактор.</summary>
    public void DisableMfa()
    {
        MfaEnabled = false;
        EncryptedTotpSecret = null;
    }
}
