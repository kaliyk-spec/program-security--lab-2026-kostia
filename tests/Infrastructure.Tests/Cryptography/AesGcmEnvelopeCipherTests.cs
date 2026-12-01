using System.Text;
using SecureVault.Infrastructure.Cryptography;
using SecureVault.Infrastructure.Exception;

namespace SecureVault.Infrastructure.Tests.Cryptography;

/// <summary>I-1: authenticated encryption detects any modification of stored ciphertext (SP-8.7).</summary>
public class AesGcmEnvelopeCipherTests
{
    private static readonly byte[] Payload = Encoding.UTF8.GetBytes("2026_kbzi-23-1_Kaliy_Kostia_варіант:6");
    private readonly AesGcmEnvelopeCipher _cipher = new(TestKeys.Provider());
    private readonly Guid _secretId = Guid.NewGuid();
    private readonly Guid _ownerId = Guid.NewGuid();

    [Fact]
    public void RoundTrip_ReturnsOriginalPayload()
    {
        EnvelopeCiphertext data = _cipher.Encrypt(Payload, _secretId, _ownerId);

        Assert.Equal(Payload, _cipher.Decrypt(data, _secretId, _ownerId));
        Assert.Equal(12, data.Nonce.Length);
        Assert.Equal(16, data.Tag.Length);
        Assert.Equal(32, data.WrappedDek.Length);
    }

    [Fact]
    public void Encrypt_SamePayloadTwice_ProducesDifferentNonceAndCiphertext()
    {
        EnvelopeCiphertext a = _cipher.Encrypt(Payload, _secretId, _ownerId);
        EnvelopeCiphertext b = _cipher.Encrypt(Payload, _secretId, _ownerId);

        Assert.NotEqual(a.Nonce, b.Nonce);
        Assert.NotEqual(a.Ciphertext, b.Ciphertext);
    }

    public static TheoryData<string> TamperedFields => new()
    {
        nameof(EnvelopeCiphertext.Ciphertext),
        nameof(EnvelopeCiphertext.Tag),
        nameof(EnvelopeCiphertext.Nonce),
        nameof(EnvelopeCiphertext.WrappedDek),
        nameof(EnvelopeCiphertext.DekTag),
        nameof(EnvelopeCiphertext.DekNonce),
    };

    [Theory]
    [MemberData(nameof(TamperedFields))]
    public void Decrypt_Fails_WhenOneByteOfStoredFieldIsModified(string field)
    {
        EnvelopeCiphertext data = _cipher.Encrypt(Payload, _secretId, _ownerId);
        EnvelopeCiphertext tampered = field switch
        {
            nameof(EnvelopeCiphertext.Ciphertext) => data with { Ciphertext = TestKeys.Flip(data.Ciphertext) },
            nameof(EnvelopeCiphertext.Tag) => data with { Tag = TestKeys.Flip(data.Tag) },
            nameof(EnvelopeCiphertext.Nonce) => data with { Nonce = TestKeys.Flip(data.Nonce) },
            nameof(EnvelopeCiphertext.WrappedDek) => data with { WrappedDek = TestKeys.Flip(data.WrappedDek) },
            nameof(EnvelopeCiphertext.DekTag) => data with { DekTag = TestKeys.Flip(data.DekTag) },
            _ => data with { DekNonce = TestKeys.Flip(data.DekNonce) },
        };

        var ex = Assert.Throws<IntegrityViolationException>(() => _cipher.Decrypt(tampered, _secretId, _ownerId));
        Assert.Equal(IntegritySubject.SecretPayload, ex.Subject);
    }

    [Fact]
    public void Decrypt_Fails_WhenCiphertextMovedToAnotherRecord()
    {
        EnvelopeCiphertext data = _cipher.Encrypt(Payload, _secretId, _ownerId);

        Assert.Throws<IntegrityViolationException>(() => _cipher.Decrypt(data, Guid.NewGuid(), _ownerId));
        Assert.Throws<IntegrityViolationException>(() => _cipher.Decrypt(data, _secretId, Guid.NewGuid()));
    }

    [Fact]
    public void Decrypt_Fails_WhenTagTruncated()
    {
        EnvelopeCiphertext data = _cipher.Encrypt(Payload, _secretId, _ownerId);

        Assert.Throws<IntegrityViolationException>(
            () => _cipher.Decrypt(data with { Tag = data.Tag[..8] }, _secretId, _ownerId));
    }

    [Fact]
    public void Decrypt_Fails_WhenKeyVersionUnknown()
    {
        EnvelopeCiphertext data = _cipher.Encrypt(Payload, _secretId, _ownerId);

        Assert.Throws<MasterKeyException>(() => _cipher.Decrypt(data with { KeyVersion = 99 }, _secretId, _ownerId));
    }

    [Fact]
    public void ToString_DoesNotRevealFields()
    {
        EnvelopeCiphertext data = _cipher.Encrypt(Payload, _secretId, _ownerId);

        Assert.DoesNotContain(Convert.ToHexString(data.Ciphertext), data.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("System.Byte[]", data.ToString());
    }
}
