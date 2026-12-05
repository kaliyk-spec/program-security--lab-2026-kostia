using System.Text;
using SecureVault.Identity.Domain.ValueObject;
using SecureVault.Infrastructure.Cryptography;
using SecureVault.Infrastructure.Exception;
using SecureVault.Vault.Domain.ValueObject;

namespace SecureVault.Infrastructure.Tests.Cryptography;

/// <summary>
/// Real AES-256-GCM behind the domain contract <c>ICryptoProvider</c>.
/// Unlike AES-CTR, a modified ciphertext is rejected instead of decrypting to attacker-chosen data.
/// </summary>
public class VaultCryptoProviderTests
{
    private static readonly byte[] Payload = Encoding.UTF8.GetBytes("2026_kbzi-23-1_kalii_kostiantyn_06");
    private readonly VaultCryptoProvider _crypto = new(TestKeys.Provider());
    private readonly SecretIdVO _secretId = SecretIdVO.New();
    private readonly UserIdVO _ownerId = UserIdVO.New();

    [Fact]
    public void RoundTrip_ThroughValueObject()
    {
        EncryptedDataVO data = _crypto.Encrypt(Payload, _secretId, _ownerId);

        Assert.Equal(Payload, _crypto.Decrypt(data, _secretId, _ownerId));
        Assert.Equal(_crypto.ActiveKeyVersion, data.KeyVersion);
        Assert.NotEqual(Payload, data.Ciphertext);
    }

    [Fact]
    public void Decrypt_Rejects_CtrStyleKnownPlaintextSubstitution()
    {
        // The CTR attack: XOR the keystream with the known/new plaintext — here, flip bytes of "06" → "99".
        EncryptedDataVO data = _crypto.Encrypt(Payload, _secretId, _ownerId);
        byte[] forged = data.Ciphertext;
        forged[^2] ^= (byte)('0' ^ '9');
        forged[^1] ^= (byte)('6' ^ '9');
        var tampered = new EncryptedDataVO(forged, data.Nonce, data.Tag, data.WrappedDek, data.DekNonce, data.DekTag, data.KeyVersion);

        Assert.Throws<IntegrityViolationException>(() => _crypto.Decrypt(tampered, _secretId, _ownerId));
    }

    [Fact]
    public void Decrypt_Rejects_AnotherOwner()
    {
        EncryptedDataVO data = _crypto.Encrypt(Payload, _secretId, _ownerId);

        Assert.Throws<IntegrityViolationException>(() => _crypto.Decrypt(data, _secretId, UserIdVO.New()));
    }
}
