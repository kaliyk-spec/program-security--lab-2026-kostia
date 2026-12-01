using System.Security.Cryptography;
using System.Text;

namespace SecureVault.Infrastructure.Cryptography.Integrity;

/// <summary>HKDF-SHA256 key separation: <c>info = "{purpose}.v{version}"</c>, output 256 bits.</summary>
public static class IntegrityKeyDerivation
{
    /// <summary>Size of master and derived keys in bytes.</summary>
    public const int KeySizeBytes = 32;

    /// <summary>Derives a purpose-specific key.</summary>
    /// <param name="masterKey">256-bit master key.</param>
    /// <param name="purpose">One of <see cref="IntegrityKeyPurpose"/>.</param>
    /// <param name="keyVersion">Master key version (&gt; 0).</param>
    /// <returns>New 32-byte array; caller clears it after use.</returns>
    /// <exception cref="ArgumentException">Master key is not 256 bits or purpose is empty.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Version is not positive.</exception>
    public static byte[] DeriveKey(ReadOnlySpan<byte> masterKey, string purpose, int keyVersion)
    {
        if (masterKey.Length != KeySizeBytes)
        {
            throw new ArgumentException("Master key must be 256 bits.", nameof(masterKey));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(purpose);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(keyVersion);

        byte[] info = Encoding.UTF8.GetBytes($"{purpose}.v{keyVersion}");
        byte[] output = new byte[KeySizeBytes];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, output, ReadOnlySpan<byte>.Empty, info);
        return output;
    }
}
