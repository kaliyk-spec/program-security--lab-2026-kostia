using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SecureVault.Infrastructure.Licensing;

namespace SecureVault.Identity.Api.Controllers;

/// <summary>Стан ліцензії інсталяції (лише для адміністратора; ліцензійні дані не є секретом, але й не публічні).</summary>
[ApiController]
[Route("api/license")]
[Authorize(Roles = "Administrator")]
public sealed class LicenseController : ControllerBase
{
    /// <summary>Встановлена ліцензія, права, що діють зараз, і використані місця.</summary>
    [HttpGet]
    public async Task<IActionResult> Get(
        [FromServices] LicenseProvider licenses,
        [FromServices] IUserSeatCounter seats,
        CancellationToken ct)
    {
        var installed = licenses.Installed;
        var current = licenses.Current;

        return Ok(new
        {
            installedEdition = installed.Edition.ToString(),
            effectiveEdition = current.Edition.ToString(),
            licenseId = installed.LicenseId,
            licensee = installed.Licensee,
            expiresAtUtc = installed.ExpiresAtUtc,
            maxUsers = current.MaxUsers,
            usedUsers = await seats.CountAsync(ct),
            features = current.Features
        });
    }
}
