namespace SecureVault.Infrastructure.Cryptography;

/// <summary>Provides purpose-separated keys derived from the master key.</summary>
public interface IIntegrityKeyProvider
{
    /// <summary>Version used for new protections.</summary>
    int ActiveKeyVersion { get; }

    /// <summary>
    /// Returns a fresh copy of the 256-bit key for <paramref name="purpose"/>.
    /// The caller must clear it with <c>CryptographicOperations.ZeroMemory</c>.
    /// </summary>
    /// <param name="purpose">One of <see cref="Integrity.IntegrityKeyPurpose"/>.</param>
    /// <param name="keyVersion">Master key version.</param>
    /// <exception cref="Exception.MasterKeyException">Version is unknown.</exception>
    byte[] GetKey(string purpose, int keyVersion);
}
