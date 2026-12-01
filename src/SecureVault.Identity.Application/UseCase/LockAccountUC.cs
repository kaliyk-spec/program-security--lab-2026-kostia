using SecureVault.Identity.Application.Command;
using SecureVault.Identity.Application.Contract;
using SecureVault.Identity.Domain.Exception;
using SecureVault.Identity.Domain.OutsourceContract;
using SecureVault.Identity.Domain.ValueObject;

namespace SecureVault.Identity.Application.UseCase;

/// <summary>
/// Адміністративне блокування облікового запису. Перевірку ролі Administrator
/// виконує Presentation (авторизація). Після блокування всі токени користувача
/// відкликаються, щоб він не продовжив роботу з виданим раніше токеном (T-21).
/// </summary>
public sealed class LockAccountUC(
    IUserRepository repository,
    ITokenService tokenService,
    IAuthAuditLogger audit)
{
    public async Task ExecuteAsync(LockAccountAC command, CancellationToken ct = default)
    {
        var target = await repository.GetByIdAsync(UserIdVO.From(command.TargetUserId), ct)
                     ?? throw new InvalidCredentialsException();

        target.Lock(UserIdVO.From(command.AdministratorId));
        await repository.UpdateAsync(target, ct);

        tokenService.RevokeAllForUser(target.Id);
        audit.AccountLocked(target.Id.Value, command.AdministratorId);
    }
}
