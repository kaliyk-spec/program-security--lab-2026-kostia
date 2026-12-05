namespace SecureVault.Vault.Domain.Exception.Registry;

/// <summary>
/// Реєстр кодів винятків сегмента Vault (<c>SVS.VAULT.*</c>). Коди іммутабельні;
/// видалені коди позначаються <see cref="System.ObsoleteAttribute"/>.
/// </summary>
public static class VaultExceptionRegistry
{
    /// <summary>Сегмент бізнес-контексту Vault.</summary>
    public const string Segment = "VAULT";

    /// <summary>Секрет не існує АБО належить іншому користувачу — відповідь однакова (SP-7.3.4).</summary>
    public const string SecretNotFound = "SVS.VAULT.1";
    public const string SecretRevoked = "SVS.VAULT.2";
    public const string SecretExpired = "SVS.VAULT.3";
    public const string InvalidStatusTransition = "SVS.VAULT.4";
    public const string InvalidExpiration = "SVS.VAULT.5";
    public const string QuotaExceeded = "SVS.VAULT.6";
    public const string InvalidSecretName = "SVS.VAULT.7";
    public const string InvalidEncryptedData = "SVS.VAULT.8";

    /// <summary>Роль суб'єкта не дозволяє операцію (RBAC, T-14).</summary>
    public const string AccessDenied = "SVS.VAULT.9";

    /// <summary>Немає перевіреного контексту автентифікації.</summary>
    public const string Unauthenticated = "SVS.VAULT.10";
}
