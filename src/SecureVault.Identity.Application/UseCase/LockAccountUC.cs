using SecureVault.Identity.Application.Command;
using SecureVault.Identity.Application.Contract;
using SecureVault.Identity.Domain.Exception;
using SecureVault.Identity.Domain.OutsourceContract;
using SecureVault.Identity.Domain.Policy;
using SecureVault.Identity.Domain.ValueObject;

namespace SecureVault.Identity.Application.UseCase;

/// <summary>
/// Адміністративне блокування облікового запису (O14). Роль Administrator перевіряє і Presentation
/// (<c>[Authorize(Roles)]</c>), і доменна політика — за серверним записом адміністратора, тому сценарій
/// безпечний за будь-якого способу виклику (SP-7.3.1). Роль перевіряється ДО завантаження цілі, щоб
/// користувач не міг дізнатися, які облікові записи існують. Після блокування всі токени цілі
/// відкликаються (T-21).
/// </summary>
public sealed class LockAccountUC(
    IUserRepository repository,
    ITokenService tokenService,
    IAuthAuditLogger audit)
{
    /// <exception cref="AdministratorRequiredException">Суб'єкт не адміністратор.</exception>
    /// <exception cref="AccountNotFoundException">Цільовий обліковий запис не існує.</exception>
    /// <exception cref="CannotLockSelfException">Спроба заблокувати себе.</exception>
    public async Task ExecuteAsync(LockAccountAC command, CancellationToken ct = default)
    {
        var administrator = await repository.GetByIdAsync(UserIdVO.From(command.AdministratorId), ct)
                            ?? throw new AdministratorRequiredException();
        AccountAdministrationDPolicy.EnsureAdministrator(administrator);

        var target = await repository.GetByIdAsync(UserIdVO.From(command.TargetUserId), ct)
                     ?? throw new AccountNotFoundException();
        AccountAdministrationDPolicy.EnsureCanLock(administrator, target);

        target.Lock(administrator.Id);
        await repository.UpdateAsync(target, ct);

        tokenService.RevokeAllForUser(target.Id);
        audit.AccountLocked(target.Id.Value, administrator.Id.Value);
    }
}
