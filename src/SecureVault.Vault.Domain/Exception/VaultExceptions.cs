using SecureVault.Vault.Domain.Exception.Abstracts;
using SecureVault.Vault.Domain.Exception.Registry;

namespace SecureVault.Vault.Domain.Exception;

/// <summary>
/// Секрет не існує <b>або</b> належить іншому користувачу. Один і той самий виняток для обох
/// випадків, щоб не можна було перебирати ідентифікатори чужих секретів (SP-7.3.4, T-12, T-26). → 404
/// </summary>
public sealed class SecretNotFoundException : AVaultException
{
    public SecretNotFoundException()
        : base(VaultExceptionRegistry.SecretNotFound, "Секрет не знайдено.")
    {
    }
}

/// <summary>Стан секрету (статус / строк дії) забороняє операцію — атрибутний шар моделі. → 409</summary>
public sealed class SecretStateException : AVaultException
{
    /// <param name="code"><c>SecretRevoked</c>, <c>SecretExpired</c>, <c>InvalidStatusTransition</c> або <c>InvalidExpiration</c>.</param>
    public SecretStateException(string code)
        : base(code, "Операція недоступна в поточному стані секрету.")
    {
    }
}

/// <summary>Вичерпано квоту секретів користувача (SP-7.9.2, T-28). → 409</summary>
public sealed class SecretQuotaExceededException : AVaultException
{
    public SecretQuotaExceededException()
        : base(VaultExceptionRegistry.QuotaExceeded, "Перевищено квоту секретів.")
    {
    }
}

/// <summary>Вхідні дані порушують інваріанти VO модуля Vault. → 400</summary>
public sealed class InvalidSecretDataException : AVaultException
{
    /// <param name="code"><c>InvalidSecretName</c> або <c>InvalidEncryptedData</c>.</param>
    public InvalidSecretDataException(string code)
        : base(code, "Некоректні дані секрету.")
    {
    }
}

/// <summary>Роль суб'єкта не дозволяє операцію — рольовий шар моделі (T-14). → 403</summary>
public sealed class AccessDeniedException : AVaultException
{
    public AccessDeniedException()
        : base(VaultExceptionRegistry.AccessDenied, "Доступ заборонено.")
    {
    }
}

/// <summary>Запит без перевіреного контексту автентифікації. → 401</summary>
public sealed class UnauthenticatedException : AVaultException
{
    public UnauthenticatedException()
        : base(VaultExceptionRegistry.Unauthenticated, "Потрібна автентифікація.")
    {
    }
}
