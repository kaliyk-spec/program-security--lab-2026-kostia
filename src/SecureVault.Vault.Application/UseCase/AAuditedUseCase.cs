using SecureVault.SharedKernel.Abstracts;
using SecureVault.Vault.Application.Security;
using SecureVault.Vault.Domain.Entity;
using SecureVault.Vault.Domain.Enum;
using SecureVault.Vault.Domain.OutsourceContract;
using SecureVault.Vault.Domain.Security;
using SecureVault.Vault.Domain.ValueObject;

namespace SecureVault.Vault.Application.UseCase;

/// <summary>
/// Базовий сценарій, що фіксує порядок рішення про доступ і аудитує як успіх, так і відмову:
/// <b>автентифікація → блокування → [тіло: роль → завантаження ресурсу → власник → атрибути → операція] → аудит</b>
/// (access_control.md, розд. 6; SP-7.6.1; T-25).
/// </summary>
public abstract class AAuditedUseCase
{
    protected AAuditedUseCase(AccessGuard guard, IVaultAuditLogRepository audit, IClock clock)
    {
        Guard = guard;
        Audit = audit;
        Clock = clock;
    }

    protected AccessGuard Guard { get; }

    protected IVaultAuditLogRepository Audit { get; }

    protected IClock Clock { get; }

    /// <summary>Виконати <paramref name="body"/> для автентифікованого незаблокованого суб'єкта й записати результат в аудит.</summary>
    /// <exception cref="AVaultServiceException">Будь-яка відмова: фіксується в аудиті та прокидається далі.</exception>
    protected async Task<TResult> AuditedAsync<TResult>(AuditAction action, SecretIdVO? secretId,
        Func<ActorVO, Task<TResult>> body, CancellationToken ct)
    {
        ActorVO actor;
        try
        {
            actor = await Guard.AuthenticateAsync(ct);
        }
        catch (AVaultServiceException ex)
        {
            await WriteAsync(Guard.RawSubject, action, AuditResult.Denied, secretId, ex.Code, ct);
            throw;
        }

        try
        {
            TResult result = await body(actor);
            await WriteAsync(actor.AuditName, action, AuditResult.Success, secretId, null, ct);
            return result;
        }
        catch (AVaultServiceException ex)
        {
            await WriteAsync(actor.AuditName, action, AuditResult.Denied, secretId, ex.Code, ct);
            throw;
        }
    }

    /// <summary>Варіант <see cref="AuditedAsync{TResult}"/> без результату.</summary>
    protected Task AuditedAsync(AuditAction action, SecretIdVO? secretId, Func<ActorVO, Task> body, CancellationToken ct)
        => AuditedAsync<bool>(action, secretId, async actor =>
        {
            await body(actor);
            return true;
        }, ct);

    protected Task WriteAsync(string actor, AuditAction action, AuditResult result, SecretIdVO? secretId,
        string? reasonCode, CancellationToken ct)
        => Audit.AppendAsync(new AuditLog(AuditIdVO.New(), actor, action, result, Clock.UtcNow, secretId, reasonCode), ct);
}
