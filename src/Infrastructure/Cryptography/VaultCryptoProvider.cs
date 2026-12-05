using SecureVault.Identity.Domain.ValueObject;
using SecureVault.Vault.Domain.OutsourceContract;
using SecureVault.Vault.Domain.ValueObject;

namespace SecureVault.Infrastructure.Cryptography;

/// <summary>
/// Production implementation of the domain contract <see cref="ICryptoProvider"/>: adapts
/// <see cref="AesGcmEnvelopeCipher"/> (AES-256-GCM envelope encryption) to <see cref="EncryptedDataVO"/>.
/// Keys come from <see cref="IIntegrityKeyProvider"/> (HKDF over the master key, crypto_strategy.md §2, §4).
/// </summary>
public sealed class VaultCryptoProvider : ICryptoProvider
{
    private readonly AesGcmEnvelopeCipher _cipher;
    private readonly IIntegrityKeyProvider _keys;

    /// <summary>Creates the provider.</summary>
    /// <param name="keys">Derived key provider backed by the master key store.</param>
    public VaultCryptoProvider(IIntegrityKeyProvider keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        _keys = keys;
        _cipher = new AesGcmEnvelopeCipher(keys);
    }

    /// <inheritdoc />
    public int ActiveKeyVersion => _keys.ActiveKeyVersion;

    /// <inheritdoc />
    /// <exception cref="ArgumentException">Payload is empty.</exception>
    /// <exception cref="Exception.MasterKeyException">Active key version is unavailable.</exception>
    public EncryptedDataVO Encrypt(byte[] plaintext, SecretIdVO secretId, UserIdVO ownerId)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        ArgumentNullException.ThrowIfNull(secretId);
        ArgumentNullException.ThrowIfNull(ownerId);
        return ToValueObject(_cipher.Encrypt(plaintext, secretId.Value, ownerId.Value));
    }

    /// <inheritdoc />
    /// <exception cref="Exception.IntegrityViolationException">Data was modified or AAD differs.</exception>
    /// <exception cref="Exception.MasterKeyException">Key version is unknown.</exception>
    public byte[] Decrypt(EncryptedDataVO data, SecretIdVO secretId, UserIdVO ownerId)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(secretId);
        ArgumentNullException.ThrowIfNull(ownerId);
        return _cipher.Decrypt(ToEnvelope(data), secretId.Value, ownerId.Value);
    }

    /// <inheritdoc />
    /// <exception cref="Exception.IntegrityViolationException">Wrapped DEK was modified or belongs to another record.</exception>
    /// <exception cref="Exception.MasterKeyException">Source or active key version is unknown.</exception>
    public EncryptedDataVO RewrapDataKey(EncryptedDataVO data, SecretIdVO secretId)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(secretId);
        return ToValueObject(_cipher.RewrapDataKey(ToEnvelope(data), secretId.Value, _keys.ActiveKeyVersion));
    }

    private static EncryptedDataVO ToValueObject(EnvelopeCiphertext e) =>
        new(e.Ciphertext, e.Nonce, e.Tag, e.WrappedDek, e.DekNonce, e.DekTag, e.KeyVersion);

    private static EnvelopeCiphertext ToEnvelope(EncryptedDataVO d) =>
        new(d.Ciphertext, d.Nonce, d.Tag, d.WrappedDek, d.DekNonce, d.DekTag, d.KeyVersion);
}
