namespace SecureVault.Identity.Api.Model;

/// <summary>Вхідні моделі API. Містять лише поля, які клієнт має право задавати
/// (роль, ідентифікатори тощо від клієнта не приймаються, T-10, T-20).</summary>
public sealed record RegisterRequest(string Username, string Password);

public sealed record LoginRequest(string Username, string Password, string? TotpCode);

public sealed record RefreshRequest(string RefreshToken);

public sealed record LogoutRequest(string RefreshToken);
