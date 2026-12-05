using System.Diagnostics.CodeAnalysis;
using SecureVault.Identity.Domain.Enum;
using SecureVault.Identity.Domain.ValueObject;
using SecureVault.Vault.Domain.Entity;
using SecureVault.Vault.Domain.Enum;
using SecureVault.Vault.Domain.Exception;
using SecureVault.Vault.Domain.Exception.Registry;
using SecureVault.Vault.Domain.Security;

namespace SecureVault.Vault.Domain.Policy;

// Змішана модель керування доступом (docs/internal_spec/access_control.md, розд. 3):
//   шар 1 — роль (RBAC)       → RoleDPolicy
//   шар 2 — власник           → SecretOwnershipDPolicy
//   шар 3 — атрибути (ABAC)   → AccessSecretDPolicy, ModifySecretDPolicy, RevokeSecretDPolicy,
//                               ReactivateSecretDPolicy, ExpireSecretDPolicy, SecretQuotaDPolicy
// Відмова на будь-якому шарі = відмова в операції. Усе, що не дозволено явно, заборонено (SP-4.2).

/// <summary>Шар 1 (RBAC): чи може суб'єкт узагалі виконувати такий тип операції.</summary>
public static class RoleDPolicy
{
    /// <exception cref="AccessDeniedException">Роль недостатня (T-14).</exception>
    public static void EnsureRole(ActorVO actor, UserRole required)
    {
        if (!actor.IsInRole(required))
        {
            throw new AccessDeniedException();
        }
    }

    /// <summary>Лише системний суб'єкт (операція O10 — позначення прострочених).</summary>
    /// <exception cref="AccessDeniedException">Суб'єкт не <c>SYSTEM</c>.</exception>
    public static void EnsureSystem(ActorVO actor)
    {
        if (!actor.IsSystem)
        {
            throw new AccessDeniedException();
        }
    }
}

/// <summary>
/// Шар 2 (власник): будь-яка операція над конкретним секретом дозволена лише його власнику
/// (SP-4.3, SP-7.3.3). Жодна роль, включно з Administrator, цю перевірку не обходить (T-26, T-29).
/// Відсутній і чужий секрет дають однаковий <see cref="SecretNotFoundException"/> (SP-7.3.4).
/// </summary>
public static class SecretOwnershipDPolicy
{
    /// <exception cref="SecretNotFoundException">Секрет не існує або належить іншому.</exception>
    public static void Ensure([NotNull] SecretItem? secret, UserIdVO userId)
    {
        if (secret is null || !secret.IsOwnedBy(userId))
        {
            throw new SecretNotFoundException();
        }
    }
}

/// <summary>
/// Шар 3 (атрибути) перед розшифруванням: статус <c>Active</c> <b>і</b> не минув <c>expiresAtUtc</c>,
/// навіть якщо фонова задача ще не змінила статус (SP-7.3.7, T-35).
/// </summary>
public static class AccessSecretDPolicy
{
    /// <exception cref="SecretStateException"><c>SecretRevoked</c> або <c>SecretExpired</c>.</exception>
    public static void Ensure(SecretItem secret, DateTime nowUtc)
    {
        if (secret.Status == SecretStatus.Revoked)
        {
            throw new SecretStateException(VaultExceptionRegistry.SecretRevoked);
        }

        if (secret.Status == SecretStatus.Expired || secret.IsExpiredAt(nowUtc))
        {
            throw new SecretStateException(VaultExceptionRegistry.SecretExpired);
        }
    }
}

/// <summary>Вміст, назву та строк дії можна змінювати, лише поки секрет не <c>Revoked</c> (T-23).</summary>
public static class ModifySecretDPolicy
{
    /// <exception cref="SecretStateException"><c>SecretRevoked</c>.</exception>
    public static void Ensure(SecretItem secret)
    {
        if (secret.Status == SecretStatus.Revoked)
        {
            throw new SecretStateException(VaultExceptionRegistry.SecretRevoked);
        }
    }
}

/// <summary>Відкликання блокується, якщо секрет уже <c>Revoked</c>.</summary>
public static class RevokeSecretDPolicy
{
    /// <exception cref="SecretStateException"><c>SecretRevoked</c>.</exception>
    public static void Ensure(SecretItem secret)
    {
        if (secret.Status == SecretStatus.Revoked)
        {
            throw new SecretStateException(VaultExceptionRegistry.SecretRevoked);
        }
    }
}

/// <summary>
/// Після створення / оновлення секрет не може бути простроченим: <c>Expired</c> повертається
/// в <c>Active</c> лише з майбутнім (або відсутнім) <c>expiresAtUtc</c>.
/// </summary>
public static class ReactivateSecretDPolicy
{
    /// <exception cref="SecretStateException"><c>InvalidExpiration</c>.</exception>
    public static void Ensure(DateTime? effectiveExpiresAtUtc, DateTime nowUtc)
    {
        if (effectiveExpiresAtUtc is { } expires && expires <= nowUtc)
        {
            throw new SecretStateException(VaultExceptionRegistry.InvalidExpiration);
        }
    }
}

/// <summary>Системний перехід <c>Active → Expired</c> дозволений лише після <c>expiresAtUtc</c>.</summary>
public static class ExpireSecretDPolicy
{
    /// <exception cref="SecretStateException"><c>InvalidStatusTransition</c>.</exception>
    public static void Ensure(SecretItem secret, DateTime nowUtc)
    {
        if (secret.Status != SecretStatus.Active || !secret.IsExpiredAt(nowUtc))
        {
            throw new SecretStateException(VaultExceptionRegistry.InvalidStatusTransition);
        }
    }
}

/// <summary>Квота секретів користувача (SP-7.9.2, T-28).</summary>
public static class SecretQuotaDPolicy
{
    /// <exception cref="SecretQuotaExceededException">Квоту вичерпано.</exception>
    public static void Ensure(int currentCount, int quota)
    {
        if (currentCount >= quota)
        {
            throw new SecretQuotaExceededException();
        }
    }
}
