using System.Security.Cryptography;
using SecureVault.Identity.Domain.Enum;
using SecureVault.Vault.Application.Command;
using SecureVault.Vault.Application.Dto;
using SecureVault.Vault.Application.Security;
using SecureVault.Vault.Domain.Entity;
using SecureVault.Vault.Domain.Enum;
using SecureVault.Vault.Domain.OutsourceContract;
using SecureVault.Vault.Domain.Policy;
using SecureVault.Vault.Domain.Security;
using SecureVault.Vault.Domain.ValueObject;

namespace SecureVault.Vault.Application.UseCase;

/// <summary>O1 — створити секрет. Власник — завжди поточний користувач; перевіряється квота (T-10, T-22, T-28).</summary>
public sealed class StoreSecretUC(
    AccessGuard guard, IVaultAuditLogRepository audit, IClock clock,
    ISecretRepository secrets, ICryptoProvider crypto, VaultLimits limits)
    : AAuditedUseCase(guard, audit, clock)
{
    /// <returns>Id нового секрету.</returns>
    public async Task<Guid> ExecuteAsync(StoreSecretAC command, CancellationToken ct = default)
    {
        var secretId = SecretIdVO.New();
        try
        {
            return await AuditedAsync(AuditAction.Stored, secretId, async actor =>
            {
                RoleDPolicy.EnsureRole(actor, UserRole.User);
                var ownerId = actor.RequireUserId();                              // власник лише з контексту
                SecretQuotaDPolicy.Ensure(await secrets.CountByOwnerAsync(ownerId, ct), limits.MaxSecretsPerUser);

                var name = SecretNameVO.Create(command.Name);
                var payload = crypto.Encrypt(command.Value, secretId, ownerId);
                var secret = SecretItem.Create(secretId, ownerId, name, payload, Clock.UtcNow, command.ExpiresAtUtc);
                await secrets.AddAsync(secret, ct);
                return secretId.Value;
            }, ct);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(command.Value);
        }
    }
}

/// <summary>
/// База для операцій над ОДНИМ власним секретом:
/// роль (User) → завантаження → власник → операція (атрибути перевіряються в сутності доменними політиками) → збереження.
/// </summary>
public abstract class AOwnSecretCommandUC(
    AccessGuard guard, IVaultAuditLogRepository audit, IClock clock, ISecretRepository secrets)
    : AAuditedUseCase(guard, audit, clock)
{
    protected ISecretRepository Secrets { get; } = secrets;

    protected Task OnOwnSecretAsync(AuditAction action, Guid rawSecretId, Func<SecretItem, Task> operation, CancellationToken ct)
    {
        var secretId = SecretIdVO.From(rawSecretId);

        return AuditedAsync(action, secretId, async (ActorVO actor) =>
        {
            RoleDPolicy.EnsureRole(actor, UserRole.User);
            var secret = await Secrets.GetByIdAsync(secretId, ct);
            SecretOwnershipDPolicy.Ensure(secret, actor.RequireUserId());
            await operation(secret);
        }, ct);
    }
}

/// <summary>O4 — замінити вміст (реактивує <c>Expired</c>; <c>Revoked</c> — відмова).</summary>
public sealed class UpdateSecretPayloadUC(
    AccessGuard guard, IVaultAuditLogRepository audit, IClock clock,
    ISecretRepository secrets, ICryptoProvider crypto)
    : AOwnSecretCommandUC(guard, audit, clock, secrets)
{
    public async Task ExecuteAsync(UpdateSecretPayloadAC command, CancellationToken ct = default)
    {
        try
        {
            await OnOwnSecretAsync(AuditAction.Updated, command.SecretId, async secret =>
            {
                ModifySecretDPolicy.Ensure(secret);                                 // відмова ще до шифрування
                var payload = crypto.Encrypt(command.Value, secret.Id, secret.OwnerId);
                secret.ReplacePayload(payload, command.NewExpiresAtUtc, Clock.UtcNow);
                await Secrets.UpdateAsync(secret, ct);
            }, ct);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(command.Value);
        }
    }
}

/// <summary>O5 — змінити або прибрати строк дії.</summary>
public sealed class UpdateSecretExpirationUC(
    AccessGuard guard, IVaultAuditLogRepository audit, IClock clock, ISecretRepository secrets)
    : AOwnSecretCommandUC(guard, audit, clock, secrets)
{
    public Task ExecuteAsync(UpdateSecretExpirationAC command, CancellationToken ct = default)
        => OnOwnSecretAsync(AuditAction.ExpirationChanged, command.SecretId, secret =>
        {
            secret.ChangeExpiration(command.NewExpiresAtUtc, Clock.UtcNow);
            return Secrets.UpdateAsync(secret, ct);
        }, ct);
}

/// <summary>O6 — перейменувати.</summary>
public sealed class RenameSecretUC(
    AccessGuard guard, IVaultAuditLogRepository audit, IClock clock, ISecretRepository secrets)
    : AOwnSecretCommandUC(guard, audit, clock, secrets)
{
    public Task ExecuteAsync(RenameSecretAC command, CancellationToken ct = default)
        => OnOwnSecretAsync(AuditAction.Renamed, command.SecretId, secret =>
        {
            secret.Rename(SecretNameVO.Create(command.NewName));
            return Secrets.UpdateAsync(secret, ct);
        }, ct);
}

/// <summary>O7 — відкликати (термінальний стан).</summary>
public sealed class RevokeSecretUC(
    AccessGuard guard, IVaultAuditLogRepository audit, IClock clock, ISecretRepository secrets)
    : AOwnSecretCommandUC(guard, audit, clock, secrets)
{
    public Task ExecuteAsync(RevokeSecretAC command, CancellationToken ct = default)
        => OnOwnSecretAsync(AuditAction.Revoked, command.SecretId, secret =>
        {
            secret.Revoke();
            return Secrets.UpdateAsync(secret, ct);
        }, ct);
}

/// <summary>O8 — видалити (будь-який статус; аудит зберігається).</summary>
public sealed class DeleteSecretUC(
    AccessGuard guard, IVaultAuditLogRepository audit, IClock clock, ISecretRepository secrets)
    : AOwnSecretCommandUC(guard, audit, clock, secrets)
{
    public Task ExecuteAsync(DeleteSecretAC command, CancellationToken ct = default)
        => OnOwnSecretAsync(AuditAction.Deleted, command.SecretId, secret => Secrets.DeleteAsync(secret.Id, ct), ct);
}

/// <summary>
/// O10 — системний перехід <c>Active → Expired</c>. Виконується лише як <c>SYSTEM</c> з фонової задачі;
/// не має контексту автентифікації та не доступний через публічний API.
/// </summary>
public sealed class MarkSecretsAsExpiredUC(ISecretRepository secrets, IVaultAuditLogRepository audit, IClock clock)
{
    /// <returns>Кількість секретів, позначених простроченими.</returns>
    public async Task<int> ExecuteAsync(MarkSecretsAsExpiredAC command, CancellationToken ct = default)
    {
        var actor = ActorVO.SystemActor;
        RoleDPolicy.EnsureSystem(actor);
        var now = clock.UtcNow;

        int count = 0;
        foreach (var secret in (await secrets.ListAllAsync(ct))
                 .Where(s => s.Status == SecretStatus.Active && s.IsExpiredAt(now)))
        {
            secret.MarkExpired(now);
            await secrets.UpdateAsync(secret, ct);
            await audit.AppendAsync(
                new AuditLog(AuditIdVO.New(), actor.AuditName, AuditAction.Expired, AuditResult.Success, now, secret.Id), ct);
            count++;
        }

        return count;
    }
}

/// <summary>
/// Ротація майстер-ключа (SP-6.5, crypto_strategy.md розд. 5): для кожного секрету зі старою
/// <c>KeyVersion</c> ключ даних перешифровується активною версією. Вміст секретів не розшифровується.
/// Виконується лише як <c>SYSTEM</c> з фонової задачі.
/// </summary>
public sealed class RewrapDataKeysUC(ISecretRepository secrets, IVaultAuditLogRepository audit, IClock clock, ICryptoProvider crypto)
{
    /// <returns>Кількість секретів, ключі даних яких перешифровано.</returns>
    /// <remarks>
    /// Помилка перевірки цілісності одного запису перериває задачу (fail securely, SP-4.5):
    /// вже оброблені записи залишаються коректними, повторний запуск продовжить з місця зупинки.
    /// </remarks>
    public async Task<int> ExecuteAsync(RewrapDataKeysAC command, CancellationToken ct = default)
    {
        var actor = ActorVO.SystemActor;
        RoleDPolicy.EnsureSystem(actor);
        int activeVersion = crypto.ActiveKeyVersion;

        int count = 0;
        foreach (var secret in (await secrets.ListAllAsync(ct))
                 .Where(s => s.EncryptedPayload.KeyVersion != activeVersion))
        {
            var rewrapped = crypto.RewrapDataKey(secret.EncryptedPayload, secret.Id);
            secret.RotateDataKey(rewrapped);
            await secrets.UpdateAsync(secret, ct);
            await audit.AppendAsync(
                new AuditLog(AuditIdVO.New(), actor.AuditName, AuditAction.KeyRotated, AuditResult.Success, clock.UtcNow, secret.Id), ct);
            count++;
        }

        return count;
    }
}
