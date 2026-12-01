using SecureVault.Identity.Application.Command;
using SecureVault.Identity.Application.Dto;
using SecureVault.Identity.Domain.Exception;
using SecureVault.Identity.Domain.OutsourceContract;

namespace SecureVault.Identity.Application.UseCase;

/// <summary>
/// Оновлення сеансу за refresh-токеном із ротацією: старий токен відкликається,
/// видається нова пара (SP-7.2.3).
/// </summary>
public sealed class RefreshTokenUC(IUserRepository repository, ITokenService tokenService)
{
    public async Task<AuthResultDTO> ExecuteAsync(RefreshTokenAC command, CancellationToken ct = default)
    {
        var userId = tokenService.ValidateRefreshToken(command.RefreshToken)
                     ?? throw new InvalidCredentialsException();

        var account = await repository.GetByIdAsync(userId, ct)
                      ?? throw new InvalidCredentialsException();

        // Заблокований користувач не може оновити сеанс (T-21).
        if (account.IsLocked)
        {
            tokenService.RevokeAllForUser(userId);
            throw new AccountLockedException();
        }

        tokenService.Revoke(command.RefreshToken); // ротація: старий більше недійсний
        var tokens = tokenService.Issue(account);

        return new AuthResultDTO(
            tokens.AccessToken,
            tokens.AccessExpiresAtUtc,
            tokens.RefreshToken,
            tokens.RefreshExpiresAtUtc);
    }
}
