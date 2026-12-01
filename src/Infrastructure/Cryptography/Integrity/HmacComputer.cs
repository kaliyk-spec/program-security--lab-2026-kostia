using System.Security.Cryptography;

namespace SecureVault.Infrastructure.Cryptography.Integrity;

/// <summary>HMAC-SHA256 with a derived key that is cleared right after use (SP-7.4.5).</summary>
internal static class HmacComputer
{
    public static byte[] Compute(IIntegrityKeyProvider keys, string purpose, int keyVersion, byte[] data)
    {
        byte[] key = keys.GetKey(purpose, keyVersion);
        try
        {
            return HMACSHA256.HashData(key, data);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }
}
