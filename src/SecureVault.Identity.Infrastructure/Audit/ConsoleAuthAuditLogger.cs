using SecureVault.Identity.Application.Contract;

namespace SecureVault.Identity.Infrastructure.Audit;

/// <summary>
/// Демонстраційний аудит подій автентифікації у консоль (SP-7.6.2). Записи не
/// містять паролів, хешів чи токенів — лише ідентифікатори та час.
/// </summary>
public sealed class ConsoleAuthAuditLogger : IAuthAuditLogger
{
    private static void Write(string message)
        => Console.WriteLine($"[AUDIT {DateTime.UtcNow:O}] {message}");

    public void LoginSucceeded(Guid userId) => Write($"LOGIN_OK user={userId}");

    public void LoginFailed(string username) => Write($"LOGIN_FAIL username={username}");

    public void UserRegistered(Guid userId) => Write($"REGISTER user={userId}");

    public void AccountLocked(Guid userId, Guid byAdministrator)
        => Write($"ACCOUNT_LOCKED user={userId} by={byAdministrator}");

    public void AccountUnlocked(Guid userId, Guid byAdministrator)
        => Write($"ACCOUNT_UNLOCKED user={userId} by={byAdministrator}");

    public void LoggedOut(Guid userId) => Write($"LOGOUT user={userId}");
}
