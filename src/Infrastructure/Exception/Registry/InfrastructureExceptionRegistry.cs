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
}
