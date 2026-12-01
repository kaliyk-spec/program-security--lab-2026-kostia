using System.Security.Cryptography;
using System.Text;
using SecureVault.Identity.Application.Contract;

namespace SecureVault.Identity.Infrastructure.Cryptography;

/// <summary>
/// Захист чутливих даних (секрет TOTP) через AES-256-GCM. Формат виходу:
/// base64(nonce(12) || tag(16) || ciphertext).
/// </summary>
public sealed class AesSecretProtector : ISecretProtector
{
    private const int NonceSize = 12;
    private const int TagSize = 16;

    private readonly byte[] _key; // 32 байти

    /// <param name="key">Майстер-ключ 32 байти (із конфігурації середовища, SP-6.3).</param>
    public AesSecretProtector(byte[] key)
    {
        if (key.Length != 32)
        {
            throw new ArgumentException("Ключ має бути 32 байти (AES-256).", nameof(key));
        }

        _key = key;
    }

    /// <inheritdoc />
    public string Protect(string plaintext)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);
        byte[] pt = Encoding.UTF8.GetBytes(plaintext);
        byte[] ct = new byte[pt.Length];
        byte[] tag = new byte[TagSize];

        using (var aes = new AesGcm(_key, TagSize))
        {
            aes.Encrypt(nonce, pt, ct, tag);
        }

        byte[] blob = new byte[NonceSize + TagSize + ct.Length];
        Buffer.BlockCopy(nonce, 0, blob, 0, NonceSize);
        Buffer.BlockCopy(tag, 0, blob, NonceSize, TagSize);
        Buffer.BlockCopy(ct, 0, blob, NonceSize + TagSize, ct.Length);
        return Convert.ToBase64String(blob);
    }

    /// <inheritdoc />
    public string Unprotect(string ciphertext)
    {
        byte[] blob = Convert.FromBase64String(ciphertext);
        byte[] nonce = blob[..NonceSize];
        byte[] tag = blob[NonceSize..(NonceSize + TagSize)];
        byte[] ct = blob[(NonceSize + TagSize)..];
        byte[] pt = new byte[ct.Length];

        using (var aes = new AesGcm(_key, TagSize))
        {
            aes.Decrypt(nonce, ct, tag, pt);
        }

        return Encoding.UTF8.GetString(pt);
    }
}
