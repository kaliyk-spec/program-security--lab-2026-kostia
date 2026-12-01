using System.Security.Cryptography;
using System.Text;

namespace SecureVault.Infrastructure.Cryptography.Integrity;

/// <summary>
/// I-5: refresh tokens are 256-bit CSPRNG values, stored only as SHA-256. A plain fast hash is sufficient
/// because the input has full entropy (unlike passwords, which use Argon2id).
/// </summary>
public static class RefreshTokenHasher
{
    /// <summary>Random token size in bytes.</summary>
    public const int TokenSizeBytes = 32;

    /// <summary>Generates a new token (hex, 64 chars) to hand to the client.</summary>
    public static string GenerateToken() => Convert.ToHexString(RandomNumberGenerator.GetBytes(TokenSizeBytes));

    /// <summary>SHA-256 of the token, the only value persisted.</summary>
    /// <param name="token">Token presented by the client.</param>
    public static byte[] Hash(string token)
    {
        ArgumentNullException.ThrowIfNull(token);
        return SHA256.HashData(Encoding.UTF8.GetBytes(token));
    }

    /// <summary>Constant-time check of a presented token against the stored hash.</summary>
    /// <param name="token">Token presented by the client.</param>
    /// <param name="storedHash">Stored SHA-256.</param>
    public static bool Matches(string token, ReadOnlySpan<byte> storedHash) =>
        storedHash.Length == SHA256.HashSizeInBytes
        && CryptographicOperations.FixedTimeEquals(Hash(token), storedHash);
}
