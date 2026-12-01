using SecureVault.Identity.Domain.ValueObject;
using SecureVault.SharedKernel.Abstracts;

namespace SecureVault.Identity.Domain.Event;

/// <summary>Користувача зареєстровано.</summary>
public sealed class UserRegisteredDE(UserIdVO userId, UsernameVO username) : ADomainEvent
{
    public UserIdVO UserId { get; } = userId;
    public UsernameVO Username { get; } = username;
}

/// <summary>Успішний вхід користувача.</summary>
public sealed class UserLoggedInDE(UserIdVO userId) : ADomainEvent
{
    public UserIdVO UserId { get; } = userId;
}

/// <summary>Невдала спроба входу (для аудиту, T-17).</summary>
public sealed class LoginFailedDE(UsernameVO username) : ADomainEvent
{
    public UsernameVO Username { get; } = username;
}

/// <summary>Обліковий запис заблоковано адміністратором.</summary>
public sealed class AccountLockedDE(UserIdVO userId, UserIdVO byAdministrator) : ADomainEvent
{
    public UserIdVO UserId { get; } = userId;
    public UserIdVO ByAdministrator { get; } = byAdministrator;
}

/// <summary>Обліковий запис розблоковано адміністратором.</summary>
public sealed class AccountUnlockedDE(UserIdVO userId, UserIdVO byAdministrator) : ADomainEvent
{
    public UserIdVO UserId { get; } = userId;
    public UserIdVO ByAdministrator { get; } = byAdministrator;
}

/// <summary>Пароль змінено.</summary>
public sealed class PasswordChangedDE(UserIdVO userId) : ADomainEvent
{
    public UserIdVO UserId { get; } = userId;
}

/// <summary>Увімкнено другий фактор (TOTP).</summary>
public sealed class MfaEnabledDE(UserIdVO userId) : ADomainEvent
{
    public UserIdVO UserId { get; } = userId;
}
