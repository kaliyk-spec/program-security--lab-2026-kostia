namespace SecureVault.Infrastructure.Cryptography;

/// <summary>
/// Result of envelope AES-256-GCM encryption; maps 1:1 to <c>EncryptedDataVO</c> (crypto_strategy.md §6).
/// </summary>
/// <param name="Ciphertext">Encrypted payload.</param>
/// <param name="Nonce">12-byte payload nonce.</param>
/// <param name="Tag">16-byte payload tag.</param>
/// <param name="WrappedDek">DEK encrypted with the KEK (32 bytes).</param>
/// <param name="DekNonce">12-byte DEK nonce.</param>
/// <param name="DekTag">16-byte DEK tag.</param>
/// <param name="KeyVersion">Master key version.</param>
public sealed record EnvelopeCiphertext(
    byte[] Ciphertext,
    byte[] Nonce,
    byte[] Tag,
    byte[] WrappedDek,
    byte[] DekNonce,
    byte[] DekTag,
    int KeyVersion)
{
    /// <summary>Algorithm identifier stored with the record.</summary>
    public const string Algorithm = "AES-256-GCM";

    /// <summary>Format version.</summary>
    public const int FormatVersion = 1;

    /// <inheritdoc />
    public override string ToString() => $"EnvelopeCiphertext {{ KeyVersion = {KeyVersion} }}";
}
