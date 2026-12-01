using SecureVault.Identity.Application.Command;
using SecureVault.Identity.Application.Contract;
using SecureVault.Identity.Application.Dto;
using SecureVault.Identity.Domain.Exception;
using SecureVault.Identity.Domain.OutsourceContract;
using SecureVault.Identity.Domain.Policy;
using SecureVault.Identity.Domain.ValueObject;

namespace SecureVault.Identity.Application.UseCase;

/// <summary>
/// Вхід користувача (п.17: порядок перевірки під час входу).
/// Послідовність: логін → пароль → блокування → TOTP → видача токенів.
/// Усі невдачі автентифікації дають однаковий виняток <see cref="InvalidCredentialsException"/>
/// (SP-7.2.6, T-18).
/// </summary>
public sealed class LoginUC(
    IUserRepository repository,
    IPasswordHasher passwordHasher,
    ITotpVerifier totpVerifier,
    ISecretProtector secretProtector,
    ITokenService tokenService,
    IAuthAuditLogger audit)
{
    public async Task<AuthResultDTO> ExecuteAsync(LoginAC command, CancellationToken ct = default)
    {
        UsernameVO username;
        try
        {
            username = UsernameVO.Create(command.Username);
        }
        catch (InvalidUsernameException)
        {
            throw new InvalidCredentialsException();
        }

        var account = await repository.GetByUsernameAsync(username, ct);

        // Користувача не знайдено: виконуємо фіктивне хешування, щоб зрівняти час
        // відповіді та не розкривати існування облікового запису (T-18).
        if (account is null)
        {
            _ = passwordHasher.Hash(command.Password);
            audit.LoginFailed(username.Value);
            throw new InvalidCredentialsException();
        }

        if (!passwordHasher.Verify(command.Password, account.PasswordHash.Value))
        {
            audit.LoginFailed(username.Value);
            throw new InvalidCredentialsException();
        }

        // Блокування перевіряється окремо (T-21).
        AccountLoginDPolicy.EnsureCanAuthenticate(account);

        // Другий фактор, якщо увімкнено (п.16: MFA).
        if (account.MfaEnabled)
        {
            var secret = secretProtector.Unprotect(account.EncryptedTotpSecret!);
            if (string.IsNullOrWhiteSpace(command.TotpCode) || !totpVerifier.Verify(secret, command.TotpCode))
            {
                throw new InvalidTotpCodeException();
            }
        }

        var tokens = tokenService.Issue(account);
        account.RegisterSuccessfulLogin();
        await repository.UpdateAsync(account, ct);
        audit.LoginSucceeded(account.Id.Value);

        return new AuthResultDTO(
            tokens.AccessToken,
            tokens.AccessExpiresAtUtc,
            tokens.RefreshToken,
            tokens.RefreshExpiresAtUtc);
    }
}
