using SecureVault.Identity.Domain.Enum;
using SecureVault.Vault.Application.Dto;
using SecureVault.Vault.Application.Query;
using SecureVault.Vault.Application.Security;
using SecureVault.Vault.Domain.Enum;
using SecureVault.Vault.Domain.OutsourceContract;
using SecureVault.Vault.Domain.Policy;
using SecureVault.Vault.Domain.ValueObject;

namespace SecureVault.Vault.Application.UseCase;

/// <summary>
/// O3 — прочитати вміст. Роль User (Administrator її успадковує) → власник → статус + <c>expiresAtUtc</c> → розшифрування.
/// Адміністратор отримує для чужого секрету таку саму відповідь «не знайдено», як і будь-хто (SP-4.3, T-26, T-29).
/// </summary>
public sealed class GetSecretUC(
    AccessGuard guard, IVaultAuditLogRepository audit, IClock clock,
    ISecretRepository secrets, ICryptoProvider crypto)
    : AAuditedUseCase(guard, audit, clock)
{
    public Task<SecretContentDTO> ExecuteAsync(GetSecretAQ query, CancellationToken ct = default)
    {
        var secretId = SecretIdVO.From(query.SecretId);

        return AuditedAsync(AuditAction.Accessed, secretId, async actor =>
        {
            RoleDPolicy.EnsureRole(actor, UserRole.User);                // 1. роль (RBAC)
            var userId = actor.RequireUserId();
            var secret = await secrets.GetByIdAsync(secretId, ct);      // 2. завантаження ресурсу
            SecretOwnershipDPolicy.Ensure(secret, userId);              // 3. власник
            AccessSecretDPolicy.Ensure(secret, Clock.UtcNow);           // 4. атрибути: статус, expiresAtUtc

            byte[] plaintext = crypto.Decrypt(secret.EncryptedPayload, secret.Id, secret.OwnerId);
            return new SecretContentDTO(secret.Id.Value, plaintext);
        }, ct);
    }
}

/// <summary>O2 — метадані лише власних секретів (фільтр за власником).</summary>
public sealed class ListSecretsMetadataUC(
    AccessGuard guard, IVaultAuditLogRepository audit, IClock clock, ISecretRepository secrets)
    : AAuditedUseCase(guard, audit, clock)
{
    public Task<IReadOnlyList<SecretMetadataDTO>> ExecuteAsync(ListSecretsMetadataAQ query, CancellationToken ct = default)
        => AuditedAsync<IReadOnlyList<SecretMetadataDTO>>(AuditAction.MetadataListed, null, async actor =>
        {
            RoleDPolicy.EnsureRole(actor, UserRole.User);
            var own = await secrets.ListByOwnerAsync(actor.RequireUserId(), ct);
            return own.Select(SecretMetadataDTO.From).ToList();
        }, ct);
}

/// <summary>
/// O9 — метадані всіх секретів для Administrator (SP-7.3.5). Вміст не повертається ніколи.
/// Назви чужих секретів видимі — прийнятий залишковий ризик T-27.
/// </summary>
public sealed class ListAllSecretsMetadataUC(
    AccessGuard guard, IVaultAuditLogRepository audit, IClock clock, ISecretRepository secrets)
    : AAuditedUseCase(guard, audit, clock)
{
    public Task<IReadOnlyList<SecretMetadataDTO>> ExecuteAsync(ListAllSecretsMetadataAQ query, CancellationToken ct = default)
        => AuditedAsync<IReadOnlyList<SecretMetadataDTO>>(AuditAction.MetadataListed, null, async actor =>
        {
            RoleDPolicy.EnsureRole(actor, UserRole.Administrator);      // User → AccessDenied (T-14)
            var all = await secrets.ListAllAsync(ct);
            return all.Select(SecretMetadataDTO.From).ToList();
        }, ct);
}
