using SecureVault.Identity.Domain.Exception.Abstracts;
using SecureVault.Identity.Domain.Exception.Registry;

namespace SecureVault.Identity.Domain.Exception;

/// <summary>Логін не відповідає правилам формату.</summary>
public sealed class InvalidUsernameException : AIdentityException
{
    public InvalidUsernameException(string message)
        : base(IdentityExceptionRegistry.InvalidUsername, message)
    {
    }
}

/// <summary>Порожній або некоректний хеш пароля.</summary>
public sealed class InvalidPasswordHashException : AIdentityException
{
    public InvalidPasswordHashException(string message)
        : base(IdentityExceptionRegistry.InvalidPasswordHash, message)
    {
    }
}

/// <summary>Логін уже зайнятий.</summary>
public sealed class UsernameAlreadyExistsException : AIdentityException
{
    public UsernameAlreadyExistsException()
        : base(IdentityExceptionRegistry.UsernameAlreadyExists, "Обліковий запис із таким логіном уже існує.")
    {
    }
}

/// <summary>
/// Невірні автентифікаційні дані. Єдиний виняток для входу незалежно від того,
/// чи існує обліковий запис, чи невірний пароль (SP-7.2.6, T-18).
/// </summary>
public sealed class InvalidCredentialsException : AIdentityException
{
    public InvalidCredentialsException()
        : base(IdentityExceptionRegistry.InvalidCredentials, "Невірний логін або пароль.")
    {
    }
}

/// <summary>Обліковий запис заблоковано.</summary>
public sealed class AccountLockedException : AIdentityException
{
    public AccountLockedException()
        : base(IdentityExceptionRegistry.AccountLocked, "Обліковий запис заблоковано.")
    {
    }
}

/// <summary>Невірний або прострочений одноразовий код TOTP.</summary>
public sealed class InvalidTotpCodeException : AIdentityException
{
    public InvalidTotpCodeException()
        : base(IdentityExceptionRegistry.InvalidTotpCode, "Невірний одноразовий код.")
    {
    }
}

/// <summary>Пароль не відповідає політиці складності.</summary>
public sealed class WeakPasswordException : AIdentityException
{
    public WeakPasswordException(string message)
        : base(IdentityExceptionRegistry.WeakPassword, message)
    {
    }
}

/// <summary>Операція доступна лише ролі Administrator (RBAC, T-14).</summary>
public sealed class AdministratorRequiredException : AIdentityException
{
    public AdministratorRequiredException()
        : base(IdentityExceptionRegistry.AdministratorRequired, "Операція доступна лише адміністратору.")
    {
    }
}

/// <summary>Адміністратор намагається заблокувати сам себе.</summary>
public sealed class CannotLockSelfException : AIdentityException
{
    public CannotLockSelfException()
        : base(IdentityExceptionRegistry.CannotLockSelf, "Неможливо заблокувати власний обліковий запис.")
    {
    }
}

/// <summary>Цільовий обліковий запис не знайдено.</summary>
public sealed class AccountNotFoundException : AIdentityException
{
    public AccountNotFoundException()
        : base(IdentityExceptionRegistry.AccountNotFound, "Обліковий запис не знайдено.")
    {
    }
}
