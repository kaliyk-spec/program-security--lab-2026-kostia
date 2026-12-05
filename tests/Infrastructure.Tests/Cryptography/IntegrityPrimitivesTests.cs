using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Xunit.Abstractions;

namespace SecureVault.Infrastructure.Tests.Cryptography;

/// <summary>
/// Properties of the primitives the integrity strategy relies on (integrity_strategy.md §2):
/// SHA-256 avalanche effect, HMAC-SHA256 dependence on message and key, AES-256-GCM tamper detection.
/// Every test writes the values it used (hash, key, MAC, nonce, ciphertext, tag) to the test output.
/// </summary>
public class IntegrityPrimitivesTests(ITestOutputHelper output)
{
    private const string Message = "2026_kbzi-23-1_Kaliy_Kostia_варіант:6";
    private const int DigestBits = 256;

    // Binomial(256, 0.5): mean 128, sd 8. ±6 sd keeps the check deterministic in practice.
    private const int MinChangedBits = 80;
    private const int MaxChangedBits = 176;

    private static readonly byte[] MessageBytes = Encoding.UTF8.GetBytes(Message);
    private static readonly byte[] ModifiedBytes = Encoding.UTF8.GetBytes(ChangeOneChar(Message));

    [Fact]
    public void Sha256_OneCharacterChanged_ChangesAboutHalfOfTheBits()
    {
        byte[] hash1 = SHA256.HashData(MessageBytes);
        byte[] hash2 = SHA256.HashData(ModifiedBytes);
        int changed = ChangedBits(hash1, hash2);

        output.WriteLine($"Message:          {Message} ({MessageBytes.Length} bytes UTF-8)");
        output.WriteLine($"SHA-256 #1:       {Hex(hash1)}");
        output.WriteLine($"Modified message: {ChangeOneChar(Message)}");
        output.WriteLine($"SHA-256 #2:       {Hex(hash2)}");
        output.WriteLine($"Changed bits:     {changed}/{DigestBits} ({changed / (double)DigestBits:P1})");

        Assert.InRange(changed, MinChangedBits, MaxChangedBits);
    }

    [Fact]
    public void HmacSha256_ModifiedMessage_FailsVerification()
    {
        byte[] key1 = RandomNumberGenerator.GetBytes(32);
        byte[] mac1 = HMACSHA256.HashData(key1, MessageBytes);

        bool valid = CryptographicOperations.FixedTimeEquals(HMACSHA256.HashData(key1, ModifiedBytes), mac1);

        output.WriteLine($"Key #1:  {Hex(key1)}");
        output.WriteLine($"HMAC #1: {Hex(mac1)}");
        output.WriteLine($"Verify modified message against HMAC #1: {(valid ? "VALID" : "INVALID")}");

        Assert.True(CryptographicOperations.FixedTimeEquals(HMACSHA256.HashData(key1, MessageBytes), mac1));
        Assert.False(valid);
    }

    [Fact]
    public void HmacSha256_OneKeyBitFlipped_FailsVerification_AndChangesAboutHalfOfTheBits()
    {
        byte[] key1 = RandomNumberGenerator.GetBytes(32);
        byte[] mac1 = HMACSHA256.HashData(key1, MessageBytes);

        int bit = RandomNumberGenerator.GetInt32(key1.Length * 8);
        byte[] key2 = (byte[])key1.Clone();
        key2[bit / 8] ^= (byte)(1 << (bit % 8));

        bool valid = CryptographicOperations.FixedTimeEquals(HMACSHA256.HashData(key2, MessageBytes), mac1);
        byte[] mac2 = HMACSHA256.HashData(key2, MessageBytes);
        int changed = ChangedBits(mac1, mac2);

        output.WriteLine($"Key #1:  {Hex(key1)}");
        output.WriteLine($"Key #2:  {Hex(key2)} (bit {bit} flipped, differs by {ChangedBits(key1, key2)} bit)");
        output.WriteLine($"Verify HMAC #1 with key #2: {(valid ? "VALID" : "INVALID")}");
        output.WriteLine($"HMAC #1: {Hex(mac1)}");
        output.WriteLine($"HMAC #2: {Hex(mac2)}");
        output.WriteLine($"Changed bits: {changed}/{DigestBits} ({changed / (double)DigestBits:P1})");

        Assert.Equal(1, ChangedBits(key1, key2));
        Assert.False(valid);
        Assert.InRange(changed, MinChangedBits, MaxChangedBits);
    }

    [Fact]
    public void AesGcm_OneCiphertextByteChanged_FailsTagCheck_AndReturnsNoPlaintext()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        byte[] nonce = RandomNumberGenerator.GetBytes(AesGcm.NonceByteSizes.MaxSize); // 96 bits
        byte[] ciphertext = new byte[MessageBytes.Length];
        byte[] tag = new byte[AesGcm.TagByteSizes.MaxSize];                         // 128 bits

        using var aes = new AesGcm(key, tag.Length);
        aes.Encrypt(nonce, MessageBytes, ciphertext, tag);

        byte[] decrypted = new byte[ciphertext.Length];
        aes.Decrypt(nonce, ciphertext, tag, decrypted);

        byte[] tampered = (byte[])ciphertext.Clone();
        tampered[0] ^= 0x01;
        byte[] rejectedPlaintext = new byte[tampered.Length];
        Assert.ThrowsAny<CryptographicException>(() => aes.Decrypt(nonce, tampered, tag, rejectedPlaintext));

        output.WriteLine($"AES-256-GCM key: {Hex(key)}");
        output.WriteLine($"Nonce:           {Hex(nonce)}");
        output.WriteLine($"Ciphertext:      {Hex(ciphertext)} ({ciphertext.Length} bytes)");
        output.WriteLine($"Tag:             {Hex(tag)}");
        output.WriteLine($"Decrypted:       {Encoding.UTF8.GetString(decrypted)}");
        output.WriteLine($"Tampered (byte 0 ^ 0x01): {Hex(tampered)}");
        output.WriteLine("Decrypt tampered: tag mismatch, no plaintext returned");

        Assert.Equal(MessageBytes, decrypted);
        Assert.All(rejectedPlaintext, b => Assert.Equal(0, b)); // .NET clears the output buffer on failure
    }

    /// <summary>Changes one character: the lowest bit of its code (<c>2026</c> → <c>3026</c>).</summary>
    private static string ChangeOneChar(string value) => (char)(value[0] ^ 1) + value[1..];

    private static int ChangedBits(byte[] a, byte[] b)
    {
        int count = 0;
        for (int i = 0; i < a.Length; i++)
        {
            count += BitOperations.PopCount((uint)(a[i] ^ b[i]));
        }

        return count;
    }

    private static string Hex(byte[] bytes) => Convert.ToHexString(bytes).ToLowerInvariant();
}
