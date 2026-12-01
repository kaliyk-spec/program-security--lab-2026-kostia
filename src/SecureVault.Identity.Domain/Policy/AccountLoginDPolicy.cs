using SecureVault.Identity.Domain.Entity;
using SecureVault.Identity.Domain.Exception;

namespace SecureVault.Identity.Domain.Policy;

/// <summary>
/// Доменна політика допуску до входу: інкапсулює правила, за яких обліковий запис
/// взагалі може автентифікуватися, незалежно від правильності пароля.
/// </summary>
public static class AccountLoginDPolicy
{
    /// <summary>
    /// Переконатися, що обліковий запис у стані, придатному для входу.
    /// </summary>
    /// <exception cref="AccountLockedException">Обліковий запис заблоковано (T-21).</exception>
    public static void EnsureCanAuthenticate(UserAccount account)
    {
        if (account.IsLocked)
        {
            throw new AccountLockedException();
        }
    }
}
