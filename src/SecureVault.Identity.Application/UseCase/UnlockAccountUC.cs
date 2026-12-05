using SecureVault.Identity.Application.Command;
using SecureVault.Identity.Application.Contract;
using SecureVault.Identity.Domain.Exception;
using SecureVault.Identity.Domain.OutsourceContract;
using SecureVault.Identity.Domain.Policy;
using SecureVault.Identity.Domain.ValueObject;

namespace SecureVault.Identity.Application.UseCase;

/// <summary>Адміністративне розблокування облікового запису (O15). Лише роль Administrator.</summary>
public sealed class UnlockAccountUC(IUserRepository repository, IAuthAuditLogger audit)
{
    /// <exception cref="AdministratorRequiredException">Суб'єкт не адміністратор.</exception>
    /// <exception cref="AccountNotFoundException">Цільовий обліковий запис не існує.</exception>
    public async Task ExecuteAsync(UnlockAccountAC command, CancellationToken ct = default)
    {
        var administrator = await repository.GetByIdAsync(UserIdVO.From(command.AdministratorId), ct)
                            ?? throw new AdministratorRequiredException();
        AccountAdministrationDPolicy.EnsureCanUnlock(administrator);

        var target = await repository.GetByIdAsync(UserIdVO.From(command.TargetUserId), ct)
                     ?? throw new AccountNotFoundException();

        target.Unlock(administrator.Id);
        await repository.UpdateAsync(target, ct);

        audit.AccountUnlocked(target.Id.Value, administrator.Id.Value);
    }
}
