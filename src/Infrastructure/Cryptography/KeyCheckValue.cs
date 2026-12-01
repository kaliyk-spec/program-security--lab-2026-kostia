using System.Security.Cryptography;
using SecureVault.Infrastructure.Cryptography.Integrity;

namespace SecureVault.Infrastructure.Cryptography;

/// <summary>
/// Key check value (I-7): <c>HMAC-SHA256(HKDF(master, "SVS.KeyCheck.v{N}"), "SVS.KeyCheck")[0..16]</c>.
/// Stored in configuration (not secret); proves at startup that the key store returned the expected key (T-05).
/// </summary>
public static class KeyCheckValue
{
    /// <summary>KCV length in bytes.</summary>
    public const int SizeBytes = 16;

    private static readonly byte[] Label = "SVS.KeyCheck"u8.ToArray();

    /// <summary>Computes the KCV of a master key.</summary>
    /// <param name="masterKey">256-bit master key.</param>
    /// <param name="keyVersion">Key version.</param>
    public static byte[] Compute(ReadOnlySpan<byte> masterKey, int keyVersion)
    {
        byte[] checkKey = IntegrityKeyDerivation.DeriveKey(masterKey, IntegrityKeyPurpose.KeyCheck, keyVersion);
        try
        {
            return HMACSHA256.HashData(checkKey, Label)[..SizeBytes];
        }
        finally
        {
            CryptographicOperations.ZeroMemory(checkKey);
        }
    }

    /// <summary>Constant-time comparison of the computed and expected KCV.</summary>
    /// <param name="masterKey">256-bit master key.</param>
    /// <param name="keyVersion">Key version.</param>
    /// <param name="expected">KCV from configuration.</param>
    public static bool Matches(ReadOnlySpan<byte> masterKey, int keyVersion, ReadOnlySpan<byte> expected) =>
        expected.Length == SizeBytes
        && CryptographicOperations.FixedTimeEquals(Compute(masterKey, keyVersion), expected);
}
