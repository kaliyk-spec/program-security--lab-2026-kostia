namespace SecureVault.Infrastructure.Cryptography;

/// <summary>Source of versioned 256-bit master keys (environment variable / Key Vault).</summary>
public interface IMasterKeyStore
{
    /// <summary>Version used for all new encryptions and MACs.</summary>
    int ActiveKeyVersion { get; }

    /// <summary>Returns the master key of the given version.</summary>
    /// <param name="keyVersion">Key version stored with the protected record.</param>
    /// <exception cref="Exception.MasterKeyException">Version is unknown.</exception>
    ReadOnlySpan<byte> GetMasterKey(int keyVersion);
}
