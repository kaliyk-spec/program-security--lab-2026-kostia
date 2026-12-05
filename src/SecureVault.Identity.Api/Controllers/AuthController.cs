using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SecureVault.Identity.Api.Model;
using SecureVault.Identity.Application.Command;
using SecureVault.Identity.Application.UseCase;
using SecureVault.Infrastructure.Licensing;

namespace SecureVault.Identity.Api.Controllers;

/// <summary>Ендпоінти автентифікації та керування сеансом.</summary>
[ApiController]
[Route("api/auth")]
public sealed class AuthController : ControllerBase
{
    /// <summary>Реєстрація нового облікового запису (роль завжди User).</summary>
    [HttpPost("register")]
    public async Task<IActionResult> Register(
        [FromBody] RegisterRequest request,
        [FromServices] RegisterUserUC useCase,
        [FromServices] LicenseGuard license,
        CancellationToken ct)
    {
        // Ліміт облікових записів поточної ліцензії (Community — 5); перевірка на сервері (SVS.INF.26).
        await license.EnsureUserSeatAvailableAsync(ct);
        var profile = await useCase.ExecuteAsync(new RegisterUserAC(request.Username, request.Password), ct);
        return StatusCode(StatusCodes.Status201Created, profile);
    }

    /// <summary>Вхід: повертає access- та refresh-токени.</summary>
    [HttpPost("login")]
    public async Task<IActionResult> Login(
        [FromBody] LoginRequest request,
        [FromServices] LoginUC useCase,
        CancellationToken ct)
    {
        var result = await useCase.ExecuteAsync(new LoginAC(request.Username, request.Password, request.TotpCode), ct);
        return Ok(result);
    }

    /// <summary>Оновлення сеансу за refresh-токеном (ротація).</summary>
    [HttpPost("refresh")]
    public async Task<IActionResult> Refresh(
        [FromBody] RefreshRequest request,
        [FromServices] RefreshTokenUC useCase,
        CancellationToken ct)
    {
        var result = await useCase.ExecuteAsync(new RefreshTokenAC(request.RefreshToken), ct);
        return Ok(result);
    }

    /// <summary>Вихід: відкликання refresh-токена.</summary>
    [Authorize]
    [HttpPost("logout")]
    public IActionResult Logout([FromBody] LogoutRequest request, [FromServices] LogoutUC useCase)
    {
        useCase.Execute(new LogoutAC(request.RefreshToken), CurrentUserId());
        return NoContent();
    }

    /// <summary>Увімкнути другий фактор; повертає секрет TOTP один раз.</summary>
    [Authorize]
    [HttpPost("mfa/enable")]
    public async Task<IActionResult> EnableMfa([FromServices] EnableMfaUC useCase, CancellationToken ct)
    {
        var secret = await useCase.ExecuteAsync(new EnableMfaAC(CurrentUserId()), ct);
        return Ok(new { totpSecret = secret });
    }

    /// <summary>Поточний користувач (із перевіреного контексту автентифікації).</summary>
    [Authorize]
    [HttpGet("me")]
    public IActionResult Me() => Ok(new
    {
        id = CurrentUserId(),
        username = User.FindFirstValue("username"),
        role = User.FindFirstValue(ClaimTypes.Role)
    });

    private Guid CurrentUserId()
        => Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)
                      ?? User.FindFirstValue("sub")
                      ?? throw new InvalidOperationException("Токен не містить ідентифікатора користувача."));
}
