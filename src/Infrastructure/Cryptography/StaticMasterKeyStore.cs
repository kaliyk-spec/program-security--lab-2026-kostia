using SecureVault.Infrastructure.Exception;
using SecureVault.Infrastructure.Exception.Registry;

namespace SecureVault.Infrastructure.Cryptography;

/// <summary>
/// Single-version master key store for the Identity API, which loads its 256-bit master key from
/// <c>SecureVault:MasterKey</c>. Purpose keys are derived by HKDF with distinct <c>info</c>
/// (<c>SVS.Identity.AccountMac.v1</c> here, <c>SVS.Identity.TotpSecret.v1</c> in <c>AesSecretProtector</c>), so one
/// key is never used for two tasks (SP-7.4).
/// </summary>
public sealed class StaticMasterKeyStore : IMasterKeyStore
{
    private readonly byte[] _key;

    /// <summary>Creates the store.</summary>
    /// <param name="keyVersion">Version of the key (&gt; 0).</param>
    /// <param name="masterKey">256-bit key; copied.</param>
    /// <exception cref="MasterKeyException">Key is not 256 bits.</exception>
    public StaticMasterKeyStore(int keyVersion, ReadOnlySpan<byte> masterKey)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(keyVersion);
        if (masterKey.Length != Integrity.IntegrityKeyDerivation.KeySizeBytes)
        {
            throw new MasterKeyException(InfrastructureExceptionRegistry.MasterKeyInvalid, keyVersion);
        }

        ActiveKeyVersion = keyVersion;
        _key = masterKey.ToArray();
    }

    /// <inheritdoc />
    public int ActiveKeyVersion { get; }

    /// <inheritdoc />
    public ReadOnlySpan<byte> GetMasterKey(int keyVersion) =>
        keyVersion == ActiveKeyVersion
            ? _key
            : throw new MasterKeyException(InfrastructureExceptionRegistry.MasterKeyNotFound, keyVersion);
}
