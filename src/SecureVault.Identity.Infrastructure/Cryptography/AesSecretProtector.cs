using System.Security.Cryptography;
using System.Text;
using SecureVault.Identity.Application.Contract;

namespace SecureVault.Identity.Infrastructure.Cryptography;

/// <summary>
/// Захист чутливих даних (секрет TOTP) через AES-256-GCM. Формат виходу:
/// base64(nonce(12) || tag(16) || ciphertext).
/// </summary>
/// <remarks>
/// Майстер-ключ напряму не використовується: з нього через HKDF-SHA256 виводиться окремий ключ
/// для цього призначення (розділення ключів, crypto_strategy.md розд. 2). AAD фіксує призначення,
/// тож шифротекст іншого компонента не буде прийнятий як секрет TOTP.
/// </remarks>
public sealed class AesSecretProtector : ISecretProtector
{
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int KeySize = 32;
    private const string Purpose = "SVS.Identity.TotpSecret.v1";
    private static readonly byte[] Aad = Encoding.UTF8.GetBytes(Purpose);

    private readonly byte[] _key; // похідний ключ 32 байти

    /// <param name="masterKey">Майстер-ключ 32 байти (із конфігурації середовища, SP-6.3).</param>
    /// <exception cref="ArgumentException">Ключ не 256 біт.</exception>
    public AesSecretProtector(byte[] masterKey)
    {
        ArgumentNullException.ThrowIfNull(masterKey);
        if (masterKey.Length != KeySize)
        {
            throw new ArgumentException("Ключ має бути 32 байти (AES-256).", nameof(masterKey));
        }

        _key = new byte[KeySize];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, _key, ReadOnlySpan<byte>.Empty, Aad);
    }

    /// <inheritdoc />
    public string Protect(string plaintext)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);       // новий nonce на кожне шифрування
        byte[] pt = Encoding.UTF8.GetBytes(plaintext);
        byte[] blob = new byte[NonceSize + TagSize + pt.Length];
        try
        {
            using var aes = new AesGcm(_key, TagSize);
            aes.Encrypt(nonce, pt,
                blob.AsSpan(NonceSize + TagSize), blob.AsSpan(NonceSize, TagSize), Aad);
            nonce.CopyTo(blob, 0);
            return Convert.ToBase64String(blob);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pt);
        }
    }

    /// <inheritdoc />
    /// <exception cref="CryptographicException">Дані змінено або зашифровано іншим ключем / для іншого призначення.</exception>
    public string Unprotect(string ciphertext)
    {
        byte[] blob = Convert.FromBase64String(ciphertext);
        if (blob.Length <= NonceSize + TagSize)
        {
            throw new CryptographicException("Захищені дані пошкоджено.");
        }

        byte[] pt = new byte[blob.Length - NonceSize - TagSize];
        try
        {
            using var aes = new AesGcm(_key, TagSize);
            aes.Decrypt(blob.AsSpan(0, NonceSize), blob.AsSpan(NonceSize + TagSize),
                blob.AsSpan(NonceSize, TagSize), pt, Aad);   // тег перевіряється ДО повернення даних
            return Encoding.UTF8.GetString(pt);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pt);
        }
    }
}
