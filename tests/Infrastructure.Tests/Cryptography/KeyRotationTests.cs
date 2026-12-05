using System.Text;
using SecureVault.Infrastructure.Cryptography;
using SecureVault.Infrastructure.Exception;

namespace SecureVault.Infrastructure.Tests.Cryptography;

/// <summary>Master key rotation by re-wrapping DEKs (crypto_strategy.md §5, SP-6.5).</summary>
public class KeyRotationTests
{
    private static readonly byte[] Payload = Encoding.UTF8.GetBytes("db-password");
    private readonly Dictionary<string, string?> _variables = TestKeys.RandomVariables(1, 2);
    private readonly Guid _secretId = Guid.NewGuid();
    private readonly Guid _ownerId = Guid.NewGuid();

    private AesGcmEnvelopeCipher Cipher(int active, params int[] allowed) =>
        new(new HkdfIntegrityKeyProvider(TestKeys.Store(_variables, active, allowed)));

    [Fact]
    public void Rewrap_ChangesOnlyDekFields_AndPayloadStillDecrypts()
    {
        EnvelopeCiphertext v1 = Cipher(1, 1).Encrypt(Payload, _secretId, _ownerId);

        EnvelopeCiphertext v2 = Cipher(2, 1, 2).RewrapDataKey(v1, _secretId, 2);

        Assert.Equal(2, v2.KeyVersion);
        Assert.Equal(v1.Ciphertext, v2.Ciphertext);
        Assert.Equal(v1.Nonce, v2.Nonce);
        Assert.Equal(v1.Tag, v2.Tag);
        Assert.NotEqual(v1.WrappedDek, v2.WrappedDek);
        Assert.NotEqual(v1.DekNonce, v2.DekNonce);

        // Step 4: old version removed from the key store — rotated record is still readable.
        Assert.Equal(Payload, Cipher(2, 2).Decrypt(v2, _secretId, _ownerId));
    }

    [Fact]
    public void Decrypt_OldVersionWithoutRewrap_FailsAfterOldKeyRemoved()
    {
        EnvelopeCiphertext v1 = Cipher(1, 1).Encrypt(Payload, _secretId, _ownerId);

        Assert.Throws<MasterKeyException>(() => Cipher(2, 2).Decrypt(v1, _secretId, _ownerId));
    }

    [Fact]
    public void Rewrap_SameVersion_ReturnsUnchanged()
    {
        AesGcmEnvelopeCipher cipher = Cipher(1, 1);
        EnvelopeCiphertext data = cipher.Encrypt(Payload, _secretId, _ownerId);

        Assert.Same(data, cipher.RewrapDataKey(data, _secretId, 1));
    }

    [Fact]
    public void Rewrap_Fails_WhenWrappedDekTamperedOrMovedToAnotherRecord()
    {
        EnvelopeCiphertext v1 = Cipher(1, 1).Encrypt(Payload, _secretId, _ownerId);
        AesGcmEnvelopeCipher rotating = Cipher(2, 1, 2);

        Assert.Throws<IntegrityViolationException>(
            () => rotating.RewrapDataKey(v1 with { WrappedDek = TestKeys.Flip(v1.WrappedDek) }, _secretId, 2));
        Assert.Throws<IntegrityViolationException>(() => rotating.RewrapDataKey(v1, Guid.NewGuid(), 2));
    }
}
