namespace SecureVault.Identity.Application.Command;

/// <summary>Реєстрація нового облікового запису.</summary>
public sealed record RegisterUserAC(string Username, string Password);

/// <summary>Вхід користувача (TotpCode — лише якщо увімкнено MFA).</summary>
public sealed record LoginAC(string Username, string Password, string? TotpCode = null);

/// <summary>Оновлення сеансу за refresh-токеном (ротація).</summary>
public sealed record RefreshTokenAC(string RefreshToken);

/// <summary>Вихід: відкликання наданого refresh-токена.</summary>
public sealed record LogoutAC(string RefreshToken);

/// <summary>Увімкнення другого фактора (TOTP) для користувача.</summary>
public sealed record EnableMfaAC(Guid UserId);

/// <summary>Адміністративне блокування облікового запису.</summary>
public sealed record LockAccountAC(Guid TargetUserId, Guid AdministratorId);

/// <summary>Адміністративне розблокування облікового запису.</summary>
public sealed record UnlockAccountAC(Guid TargetUserId, Guid AdministratorId);
