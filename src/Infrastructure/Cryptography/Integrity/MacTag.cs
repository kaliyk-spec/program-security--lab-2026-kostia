namespace SecureVault.Infrastructure.Cryptography.Integrity;

/// <summary>
/// Stored integrity value: HMAC-SHA256 (32 bytes) and the master key version used to derive its key.
/// </summary>
/// <param name="Mac">HMAC value.</param>
/// <param name="MacKeyVersion">Master key version.</param>
public sealed record MacTag(byte[] Mac, int MacKeyVersion)
{
    /// <summary>HMAC-SHA256 length in bytes.</summary>
    public const int SizeBytes = 32;

    /// <inheritdoc />
    public override string ToString() => $"MacTag {{ MacKeyVersion = {MacKeyVersion} }}";
}
