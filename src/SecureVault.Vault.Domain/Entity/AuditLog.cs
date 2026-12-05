using SecureVault.Vault.Domain.Enum;
using SecureVault.Vault.Domain.ValueObject;

namespace SecureVault.Vault.Domain.Entity;

/// <summary>Незмінний запис аудиту операції, зокрема відмов у доступі (SP-7.6.1, T-02, T-25).</summary>
/// <remarks>
/// Invariants: поля задаються один раз; лише додавання (append-only);
/// не містить вмісту секретів (SP-7.6.4).
/// </remarks>
public sealed class AuditLog
{
    public AuditLog(AuditIdVO id, string actor, AuditAction action, AuditResult result, DateTime performedAtUtc,
        SecretIdVO? secretId = null, string? reasonCode = null)
    {
        Id = id;
        Actor = actor;
        Action = action;
        Result = result;
        PerformedAtUtc = performedAtUtc;
        SecretId = secretId;
        ReasonCode = reasonCode;
    }

    public AuditIdVO Id { get; }

    /// <summary>Суб'єкт: id користувача, <c>SYSTEM</c> або <c>ANONYMOUS</c>.</summary>
    public string Actor { get; }

    public AuditAction Action { get; }

    public AuditResult Result { get; }

    public DateTime PerformedAtUtc { get; }

    public SecretIdVO? SecretId { get; }

    /// <summary>Код відмови (напр. <c>SVS.VAULT.1</c>).</summary>
    public string? ReasonCode { get; }
}
