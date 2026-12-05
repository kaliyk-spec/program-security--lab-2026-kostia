using System.Security.Cryptography;
using SecureVault.Infrastructure.Cryptography.Integrity;
using SecureVault.Infrastructure.Exception;

namespace SecureVault.Infrastructure.Cryptography;

/// <summary>
/// I-1: envelope encryption with AES-256-GCM (crypto_strategy.md). Payload AAD binds the ciphertext to
/// <c>SecretId ‖ OwnerId</c> (T-37); DEK AAD binds the wrapped DEK to <c>SecretId ‖ KeyVersion</c>.
/// No plaintext is returned unless both tags verify.
/// </summary>
public sealed class AesGcmEnvelopeCipher
{
    /// <summary>Nonce size (96 bits, SP-7.4.2).</summary>
    public const int NonceSizeBytes = 12;

    /// <summary>Tag size (128 bits).</summary>
    public const int TagSizeBytes = 16;

    private const int DekSizeBytes = 32;
    private readonly IIntegrityKeyProvider _keys;

    /// <summary>Creates the cipher.</summary>
    /// <param name="keys">Derived key provider (KEK purpose).</param>
    public AesGcmEnvelopeCipher(IIntegrityKeyProvider keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        _keys = keys;
    }

    /// <summary>Encrypts a payload with a fresh DEK and nonces.</summary>
    /// <param name="plaintext">Secret value; caller clears its buffer.</param>
    /// <param name="secretId">Secret id (generated before encryption, part of AAD).</param>
    /// <param name="ownerId">Owner id (part of AAD).</param>
    /// <exception cref="ArgumentException">Payload is empty.</exception>
    public EnvelopeCiphertext Encrypt(ReadOnlySpan<byte> plaintext, Guid secretId, Guid ownerId)
    {
        if (plaintext.IsEmpty)
        {
            throw new ArgumentException("Payload must not be empty.", nameof(plaintext));
        }

        int version = _keys.ActiveKeyVersion;
        byte[] kek = _keys.GetKey(IntegrityKeyPurpose.VaultKek, version);
        byte[] dek = RandomNumberGenerator.GetBytes(DekSizeBytes);
        try
        {
            byte[] nonce = RandomNumberGenerator.GetBytes(NonceSizeBytes);
            byte[] ciphertext = new byte[plaintext.Length];
            byte[] tag = new byte[TagSizeBytes];
            using (var payloadAes = new AesGcm(dek, TagSizeBytes))
            {
                payloadAes.Encrypt(nonce, plaintext, ciphertext, tag, PayloadAad(secretId, ownerId));
            }

            byte[] dekNonce = RandomNumberGenerator.GetBytes(NonceSizeBytes);
            byte[] wrappedDek = new byte[DekSizeBytes];
            byte[] dekTag = new byte[TagSizeBytes];
            using (var kekAes = new AesGcm(kek, TagSizeBytes))
            {
                kekAes.Encrypt(dekNonce, dek, wrappedDek, dekTag, DekAad(secretId, version));
            }

            return new EnvelopeCiphertext(ciphertext, nonce, tag, wrappedDek, dekNonce, dekTag, version);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    /// <summary>Verifies both tags and decrypts the payload.</summary>
    /// <param name="data">Stored envelope.</param>
    /// <param name="secretId">Secret id of the record being read.</param>
    /// <param name="ownerId">Owner id of the record being read.</param>
    /// <returns>Plaintext; caller clears it after use.</returns>
    /// <exception cref="IntegrityViolationException">Any field was modified or AAD differs.</exception>
    /// <exception cref="MasterKeyException">Key version is unknown.</exception>
    public byte[] Decrypt(EnvelopeCiphertext data, Guid secretId, Guid ownerId)
    {
        ArgumentNullException.ThrowIfNull(data);
        byte[] kek = _keys.GetKey(IntegrityKeyPurpose.VaultKek, data.KeyVersion);
        byte[] dek = new byte[DekSizeBytes];
        try
        {
            using (var kekAes = new AesGcm(kek, TagSizeBytes))
            {
                kekAes.Decrypt(data.DekNonce, data.WrappedDek, data.DekTag, dek, DekAad(secretId, data.KeyVersion));
            }

            byte[] plaintext = new byte[data.Ciphertext.Length];
            using (var payloadAes = new AesGcm(dek, TagSizeBytes))
            {
                payloadAes.Decrypt(data.Nonce, data.Ciphertext, data.Tag, plaintext, PayloadAad(secretId, ownerId));
            }

            return plaintext;
        }
        catch (CryptographicException ex)
        {
            // Tag mismatch or malformed sizes: the data is not authentic. AesGcm clears the output on failure.
            throw new IntegrityViolationException(IntegritySubject.SecretPayload, innerException: ex);
        }
        catch (ArgumentException ex)
        {
            // Wrong nonce / tag length after tampering with stored columns.
            throw new IntegrityViolationException(IntegritySubject.SecretPayload, innerException: ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    /// <summary>
    /// Key rotation (crypto_strategy.md §5): unwraps the DEK with the KEK of <c>data.KeyVersion</c> and wraps it
    /// with the KEK of <paramref name="targetKeyVersion"/> under a fresh nonce. The payload is never decrypted;
    /// <c>Ciphertext</c>, <c>Nonce</c> and <c>Tag</c> are returned unchanged.
    /// </summary>
    /// <param name="data">Stored envelope.</param>
    /// <param name="secretId">Secret id of the record (part of the DEK AAD).</param>
    /// <param name="targetKeyVersion">Master key version to wrap the DEK with.</param>
    /// <returns>Envelope with the re-wrapped DEK, or <paramref name="data"/> if it already uses the target version.</returns>
    /// <exception cref="IntegrityViolationException">Wrapped DEK was modified or belongs to another record.</exception>
    /// <exception cref="MasterKeyException">Source or target key version is unknown.</exception>
    public EnvelopeCiphertext RewrapDataKey(EnvelopeCiphertext data, Guid secretId, int targetKeyVersion)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (data.KeyVersion == targetKeyVersion)
        {
            return data;
        }

        byte[] oldKek = _keys.GetKey(IntegrityKeyPurpose.VaultKek, data.KeyVersion);
        byte[] newKek = _keys.GetKey(IntegrityKeyPurpose.VaultKek, targetKeyVersion);
        byte[] dek = new byte[DekSizeBytes];
        try
        {
            using (var oldAes = new AesGcm(oldKek, TagSizeBytes))
            {
                oldAes.Decrypt(data.DekNonce, data.WrappedDek, data.DekTag, dek, DekAad(secretId, data.KeyVersion));
            }

            byte[] dekNonce = RandomNumberGenerator.GetBytes(NonceSizeBytes);
            byte[] wrappedDek = new byte[DekSizeBytes];
            byte[] dekTag = new byte[TagSizeBytes];
            using (var newAes = new AesGcm(newKek, TagSizeBytes))
            {
                newAes.Encrypt(dekNonce, dek, wrappedDek, dekTag, DekAad(secretId, targetKeyVersion));
            }

            return data with { WrappedDek = wrappedDek, DekNonce = dekNonce, DekTag = dekTag, KeyVersion = targetKeyVersion };
        }
        catch (CryptographicException ex)
        {
            throw new IntegrityViolationException(IntegritySubject.SecretPayload, innerException: ex);
        }
        catch (ArgumentException ex)
        {
            throw new IntegrityViolationException(IntegritySubject.SecretPayload, innerException: ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
            CryptographicOperations.ZeroMemory(oldKek);
            CryptographicOperations.ZeroMemory(newKek);
        }
    }

    private static byte[] PayloadAad(Guid secretId, Guid ownerId) =>
        new CanonicalEncoder("SVS.Vault.payload.v1").AddGuid(secretId).AddGuid(ownerId).ToArray();

    private static byte[] DekAad(Guid secretId, int keyVersion) =>
        new CanonicalEncoder("SVS.Vault.dek.v1").AddGuid(secretId).AddInt32(keyVersion).ToArray();
}
