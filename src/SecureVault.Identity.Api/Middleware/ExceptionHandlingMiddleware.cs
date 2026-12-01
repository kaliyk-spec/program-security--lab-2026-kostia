using SecureVault.Identity.Domain.Exception;
using SecureVault.SharedKernel.Abstracts;

namespace SecureVault.Identity.Api.Middleware;

/// <summary>
/// Перетворює типізовані винятки на HTTP-відповіді. Клієнту віддається лише код
/// (<c>SVS.*</c>) та загальне повідомлення; трасування стеку не розкривається (SP-7.7.1, T-12).
/// </summary>
public sealed class ExceptionHandlingMiddleware(RequestDelegate next, ILogger<ExceptionHandlingMiddleware> logger)
{
    public async Task InvokeAsync(HttpContext context)
    {
        try
        {
            await next(context);
        }
        catch (AVaultServiceException ex)
        {
            context.Response.StatusCode = MapStatusCode(ex);
            await context.Response.WriteAsJsonAsync(new { code = ex.Code, message = ex.Message });
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Необроблена помилка");
            context.Response.StatusCode = StatusCodes.Status500InternalServerError;
            await context.Response.WriteAsJsonAsync(new { code = "SVS.CORE.0", message = "Внутрішня помилка сервера." });
        }
    }

    private static int MapStatusCode(AVaultServiceException ex) => ex switch
    {
        InvalidCredentialsException or InvalidTotpCodeException => StatusCodes.Status401Unauthorized,
        AccountLockedException => StatusCodes.Status403Forbidden,
        UsernameAlreadyExistsException => StatusCodes.Status409Conflict,
        _ => StatusCodes.Status400BadRequest
    };
}
