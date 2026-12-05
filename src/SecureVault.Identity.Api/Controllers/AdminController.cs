using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SecureVault.Identity.Application.Command;
using SecureVault.Identity.Application.UseCase;

namespace SecureVault.Identity.Api.Controllers;

/// <summary>
/// Адміністративні ендпоінти. Доступні лише ролі Administrator — перевірка
/// авторизації на сервері, а не приховуванням у клієнті (SP-7.3.1, T-14).
/// </summary>
[ApiController]
[Route("api/admin")]
[Authorize(Roles = "Administrator")]
public sealed class AdminController : ControllerBase
{
    /// <summary>Заблокувати обліковий запис користувача.</summary>
    [HttpPost("users/{userId:guid}/lock")]
    public async Task<IActionResult> Lock(
        Guid userId,
        [FromServices] LockAccountUC useCase,
        CancellationToken ct)
    {
        var administratorId = Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        await useCase.ExecuteAsync(new LockAccountAC(userId, administratorId), ct);
        return NoContent();
    }

    /// <summary>Розблокувати обліковий запис користувача.</summary>
    [HttpPost("users/{userId:guid}/unlock")]
    public async Task<IActionResult> Unlock(
        Guid userId,
        [FromServices] UnlockAccountUC useCase,
        CancellationToken ct)
    {
        var administratorId = Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        await useCase.ExecuteAsync(new UnlockAccountAC(userId, administratorId), ct);
        return NoContent();
    }
}
