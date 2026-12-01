using SecureVault.Infrastructure.Cryptography.Integrity;

namespace SecureVault.Infrastructure.Cryptography;

/// <summary>Derives purpose keys from <see cref="IMasterKeyStore"/> with HKDF-SHA256.</summary>
public sealed class HkdfIntegrityKeyProvider : IIntegrityKeyProvider
{
    private readonly IMasterKeyStore _store;

    /// <summary>Creates the provider.</summary>
    /// <param name="store">Master key store.</param>
    public HkdfIntegrityKeyProvider(IMasterKeyStore store)
    {
        ArgumentNullException.ThrowIfNull(store);
        _store = store;
    }

    /// <inheritdoc />
    public int ActiveKeyVersion => _store.ActiveKeyVersion;

    /// <inheritdoc />
    public byte[] GetKey(string purpose, int keyVersion) =>
        IntegrityKeyDerivation.DeriveKey(_store.GetMasterKey(keyVersion), purpose, keyVersion);
}
