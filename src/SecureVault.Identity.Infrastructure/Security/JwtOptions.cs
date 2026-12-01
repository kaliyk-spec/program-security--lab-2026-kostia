namespace SecureVault.Identity.Infrastructure.Security;

/// <summary>Налаштування токенів сеансу.</summary>
public sealed class JwtOptions
{
    public string Issuer { get; init; } = "SecureVault";

    public string Audience { get; init; } = "SecureVaultClients";

    /// <summary>Строк дії access-токена (SP-7.2.1: до 15 хвилин).</summary>
    public int AccessTokenMinutes { get; init; } = 15;

    /// <summary>Строк дії refresh-токена (SP-7.2.1: до 7 днів).</summary>
    public int RefreshTokenDays { get; init; } = 7;
}
