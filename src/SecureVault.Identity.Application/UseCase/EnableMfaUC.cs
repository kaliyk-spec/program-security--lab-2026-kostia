using SecureVault.Identity.Application.Command;
using SecureVault.Identity.Application.Contract;
using SecureVault.Identity.Domain.Exception;
using SecureVault.Identity.Domain.OutsourceContract;
using SecureVault.Identity.Domain.ValueObject;

namespace SecureVault.Identity.Application.UseCase;

/// <summary>
/// Увімкнення другого фактора (п.16: MFA). Генерує секрет TOTP, зберігає його
/// у зашифрованому вигляді та повертає відкритий секрет ОДИН раз для налаштування
/// застосунку-автентифікатора.
/// </summary>
public sealed class EnableMfaUC(
    IUserRepository repository,
    ITotpVerifier totpVerifier,
    ISecretProtector secretProtector)
{
    /// <returns>Base32-секрет TOTP для одноразового показу користувачу.</returns>
    public async Task<string> ExecuteAsync(EnableMfaAC command, CancellationToken ct = default)
    {
        var account = await repository.GetByIdAsync(UserIdVO.From(command.UserId), ct)
                      ?? throw new InvalidCredentialsException();

        var secret = totpVerifier.GenerateSecret();
        account.EnableMfa(secretProtector.Protect(secret));
        await repository.UpdateAsync(account, ct);

        return secret;
    }
}
