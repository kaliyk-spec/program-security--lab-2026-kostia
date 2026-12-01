using SecureVault.Identity.Application.Command;
using SecureVault.Identity.Application.Contract;
using SecureVault.Identity.Domain.OutsourceContract;

namespace SecureVault.Identity.Application.UseCase;

/// <summary>
/// Завершення сеансу (п.17): відкликання refresh-токена. Access-токен згасає
/// природно завдяки короткому строку дії (SP-7.2.3).
/// </summary>
public sealed class LogoutUC(ITokenService tokenService, IAuthAuditLogger audit)
{
    public void Execute(LogoutAC command, Guid currentUserId)
    {
        tokenService.Revoke(command.RefreshToken);
        audit.LoggedOut(currentUserId);
    }
}
