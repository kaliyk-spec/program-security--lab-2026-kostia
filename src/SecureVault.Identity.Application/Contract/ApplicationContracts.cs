namespace SecureVault.Identity.Application.Contract;

/// <summary>
/// Захист (шифрування) чутливих автентифікаційних даних перед зберіганням,
/// зокрема секрету TOTP. Реалізується в Infrastructure.
/// </summary>
public interface ISecretProtector
{
    string Protect(string plaintext);

    string Unprotect(string ciphertext);
}

/// <summary>
/// Журналювання подій автентифікації для аудиту (SP-7.6.2, T-17).
/// Записи не містять паролів, хешів чи токенів.
/// </summary>
public interface IAuthAuditLogger
{
    void LoginSucceeded(Guid userId);

    void LoginFailed(string username);

    void UserRegistered(Guid userId);

    void AccountLocked(Guid userId, Guid byAdministrator);

    void AccountUnlocked(Guid userId, Guid byAdministrator);

    void LoggedOut(Guid userId);
}
