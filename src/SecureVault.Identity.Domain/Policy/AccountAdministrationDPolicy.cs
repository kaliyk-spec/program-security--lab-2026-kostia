using SecureVault.Identity.Domain.Entity;
using SecureVault.Identity.Domain.Enum;
using SecureVault.Identity.Domain.Exception;

namespace SecureVault.Identity.Domain.Policy;

/// <summary>
/// Правила доступу до адміністративних операцій над обліковими записами
/// (access_control.md, O14–O15). Перевірка виконується в домені, а не лише атрибутом
/// <c>[Authorize]</c> у контролері, тому діє незалежно від способу виклику сценарію.
/// </summary>
public static class AccountAdministrationDPolicy
{
    /// <summary>Суб'єкт — активний (незаблокований) обліковий запис із роллю Administrator.</summary>
    /// <exception cref="AccountLockedException">Обліковий запис адміністратора заблоковано.</exception>
    /// <exception cref="AdministratorRequiredException">Роль не Administrator (T-14).</exception>
    public static void EnsureAdministrator(UserAccount actor)
    {
        AccountLoginDPolicy.EnsureCanAuthenticate(actor);

        if (actor.Role != UserRole.Administrator)
        {
            throw new AdministratorRequiredException();
        }
    }

    /// <summary>
    /// O14: заблокувати можна будь-який обліковий запис, зокрема іншого адміністратора, але не власний
    /// (щоб не втратити керованість системою).
    /// </summary>
    /// <exception cref="CannotLockSelfException">Ціль — сам адміністратор.</exception>
    public static void EnsureCanLock(UserAccount actor, UserAccount target)
    {
        EnsureAdministrator(actor);

        if (actor.Id == target.Id)
        {
            throw new CannotLockSelfException();
        }
    }

    /// <summary>O15: розблокувати обліковий запис може лише адміністратор.</summary>
    public static void EnsureCanUnlock(UserAccount actor) => EnsureAdministrator(actor);
}
