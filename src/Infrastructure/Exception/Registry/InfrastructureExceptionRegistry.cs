namespace SecureVault.Infrastructure.Exception.Registry;

/// <summary>
/// Immutable registry of infrastructure exception codes (<c>SVS.INF.&lt;code&gt;</c>).
/// Removed codes must be marked <see cref="ObsoleteAttribute"/>, never reused.
/// </summary>
public enum InfrastructureExceptionRegistry
{
    /// <summary>Master key of the requested version is absent in the key store.</summary>
    MasterKeyNotFound = 1,

    /// <summary>Master key is not valid Base64 or is not exactly 256 bits.</summary>
    MasterKeyInvalid = 2,

    /// <summary>Loaded master key does not match the configured key check value (KCV).</summary>
    MasterKeyCheckMismatch = 3,

    /// <summary>Integrity / authenticity verification of protected data failed.</summary>
    IntegrityViolation = 10,

    /// <summary>License file is too large, not valid JSON or misses mandatory fields (checked after the signature).</summary>
    LicenseMalformed = 20,

    /// <summary>License is issued for another product.</summary>
    LicenseProductMismatch = 21,

    /// <summary>License is bound to another installation.</summary>
    LicenseInstallationMismatch = 22,

    /// <summary>License issue date is in the future (wrong clock or rolled-back time).</summary>
    LicenseNotYetValid = 23,

    /// <summary>A license path is configured, but the license or signature file is absent.</summary>
    LicenseFileMissing = 24,

    /// <summary>Requested feature is not included in the effective license.</summary>
    LicenseFeatureNotAvailable = 25,

    /// <summary>Number of user accounts reached the license limit.</summary>
    LicenseUserLimitReached = 26,

    /// <summary>Release manifest is not valid JSON or misses mandatory fields (checked after the signature).</summary>
    ReleaseManifestMalformed = 30,

    /// <summary>Release manifest describes another product.</summary>
    ReleaseProductMismatch = 31,

    /// <summary>Release version is not newer than the installed one (rollback / downgrade attack).</summary>
    ReleaseDowngrade = 32,
}
