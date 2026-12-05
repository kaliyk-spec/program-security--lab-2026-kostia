using System.Security.Claims;
using SecureVault.Identity.Domain.Exception.Registry;
using SecureVault.Identity.Domain.OutsourceContract;
using SecureVault.Identity.Domain.ValueObject;

namespace SecureVault.Identity.Api.Middleware;

/// <summary>
/// Перевіряє статус облікового запису при КОЖНОМУ автентифікованому запиті (SP-7.2.8, T-21).
/// Access-токен живе до 15 хв, тож без цієї перевірки заблокований користувач працював би до його
/// закінчення. Заблокований або видалений обліковий запис отримує 401 незалежно від ендпоінта.
/// </summary>
public sealed class ActiveAccountMiddleware(RequestDelegate next)
{
    public async Task InvokeAsync(HttpContext context, IUserRepository users)
    {
        if (context.User.Identity?.IsAuthenticated == true)
        {
            var sub = context.User.FindFirstValue(ClaimTypes.NameIdentifier) ?? context.User.FindFirstValue("sub");
            var account = Guid.TryParse(sub, out var id) && id != Guid.Empty
                ? await users.GetByIdAsync(UserIdVO.From(id), context.RequestAborted)
                : null;

            if (account is null || account.IsLocked)
            {
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                await context.Response.WriteAsJsonAsync(account is null
                    ? new { code = IdentityExceptionRegistry.InvalidCredentials, message = "Потрібна автентифікація." }
                    : new { code = IdentityExceptionRegistry.AccountLocked, message = "Обліковий запис заблоковано." });
                return;
            }
        }

        await next(context);
    }
}
