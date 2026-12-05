using System.Text.Json.Serialization;

namespace SecureVault.Infrastructure.Licensing;

/// <summary>Edition of the server.</summary>
public enum LicenseEdition
{
    /// <summary>Free tier without a license file (Freemium base level).</summary>
    Community,

    /// <summary>Paid subscription, enabled by a signed license file.</summary>
    Pro,
}

/// <summary>Names of licensed (non-security) features. Security mechanisms are never gated (licensing_strategy.md §2).</summary>
public static class LicenseFeatures
{
    /// <summary>Export of the audit log for external SIEM / compliance.</summary>
    public const string AuditExport = "audit.export";

    /// <summary>Scheduled master key rotation and DEK re-wrapping.</summary>
    public const string KeysRotation = "keys.rotation";
}

/// <summary>
/// Content of <c>license.json</c>. Deserialized only after the signature over its exact bytes has been verified.
/// </summary>
public sealed class LicenseDocument
{
    /// <summary>Unique license identifier.</summary>
    [JsonPropertyName("licenseId")]
    public Guid LicenseId { get; init; }

    /// <summary>Product the license is issued for.</summary>
    [JsonPropertyName("productId")]
    public string? ProductId { get; init; }

    /// <summary>License owner (organization).</summary>
    [JsonPropertyName("licensee")]
    public string? Licensee { get; init; }

    /// <summary>Edition name, e.g. <c>Pro</c>.</summary>
    [JsonPropertyName("edition")]
    public string? Edition { get; init; }

    /// <summary>Issue time.</summary>
    [JsonPropertyName("issuedAt")]
    public DateTimeOffset IssuedAt { get; init; }

    /// <summary>End of the paid subscription period.</summary>
    [JsonPropertyName("expiresAt")]
    public DateTimeOffset ExpiresAt { get; init; }

    /// <summary>Maximum number of user accounts.</summary>
    [JsonPropertyName("maxUsers")]
    public int MaxUsers { get; init; }

    /// <summary>Licensed features (<see cref="LicenseFeatures"/>).</summary>
    [JsonPropertyName("features")]
    public string[]? Features { get; init; }

    /// <summary>Installation the license is bound to; <c>null</c> — not bound.</summary>
    [JsonPropertyName("installationId")]
    public Guid? InstallationId { get; init; }
}
