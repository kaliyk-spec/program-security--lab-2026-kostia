using SecureVault.Identity.Domain.Exception;
using SecureVault.Identity.Domain.OutsourceContract;
using SecureVault.Identity.Domain.Policy;
using SecureVault.Identity.Domain.ValueObject;
using SecureVault.Vault.Domain.Exception;
using SecureVault.Vault.Domain.Security;

namespace SecureVault.Vault.Application.Security;

/// <summary>
/// Перевірений контекст автентифікації поточного запиту. У Presentation реалізується з
/// валідованого JWT (claim <c>sub</c>). Ніколи не заповнюється з параметрів запиту (SP-7.3.2, T-22).
/// </summary>
public interface ICurrentUserContext
{
    /// <summary>Id автентифікованого користувача або <c>null</c>, якщо токена немає.</summary>
    Guid? UserId { get; }
}

/// <summary>
/// Перші кроки рішення про доступ, які виконує КОЖЕН сценарій до будь-чого іншого
/// (access_control.md, розд. 6): автентифікація → перевірка блокування → суб'єкт із роллю
/// із <b>серверного</b> облікового запису (а не з токена).
/// Перевірка живе в Application, тому діє для будь-якого способу виклику (Web API, CLI, інший модуль,
/// тест), а не лише для інтерфейсу (SP-7.3.1).
/// </summary>
public sealed class AccessGuard(ICurrentUserContext context, IUserRepository users)
{
    /// <summary>Ім'я суб'єкта для аудиту невдалої автентифікації: id або <c>ANONYMOUS</c>.</summary>
    public string RawSubject => context.UserId?.ToString() ?? "ANONYMOUS";

    /// <exception cref="UnauthenticatedException">Немає контексту або обліковий запис не існує.</exception>
    /// <exception cref="AccountLockedException">Обліковий запис заблоковано — перевіряється при кожному запиті (SP-7.2.8, T-21).</exception>
    public async Task<ActorVO> AuthenticateAsync(CancellationToken ct = default)
    {
        if (context.UserId is not { } rawId || rawId == Guid.Empty)
        {
            throw new UnauthenticatedException();
        }

        var account = await users.GetByIdAsync(UserIdVO.From(rawId), ct)
                      ?? throw new UnauthenticatedException();

        AccountLoginDPolicy.EnsureCanAuthenticate(account);

        return ActorVO.ForUser(account.Id, account.Role);
    }
}
