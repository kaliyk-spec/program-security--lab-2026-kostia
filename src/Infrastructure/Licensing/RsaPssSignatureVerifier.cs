using System.Security.Cryptography;

namespace SecureVault.Infrastructure.Licensing;

/// <summary>
/// Verifies RSA-PSS / SHA-256 signatures (salt = 32 bytes) with a public key only — the format produced by
/// <c>openssl dgst -sha256 -sign private.pem -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest</c>.
/// The private key never reaches the client (licensing_strategy.md §4).
/// </summary>
/// <remarks>Invariants: holds a public RSA key of at least <see cref="MinKeySizeBits"/> bits; never a private key.</remarks>
public sealed class RsaPssSignatureVerifier : IDisposable
{
    /// <summary>Minimum accepted modulus size.</summary>
    public const int MinKeySizeBits = 3072;

    private readonly RSA _rsa;

    /// <summary>Imports a public key.</summary>
    /// <param name="publicKeyPem">SubjectPublicKeyInfo PEM (<c>-----BEGIN PUBLIC KEY-----</c>).</param>
    /// <exception cref="ArgumentException">PEM contains a private key or the key is shorter than 3072 bits.</exception>
    public RsaPssSignatureVerifier(string publicKeyPem)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(publicKeyPem);
        if (publicKeyPem.Contains("PRIVATE KEY", StringComparison.Ordinal))
        {
            throw new ArgumentException("Only a public key may be embedded in the client.", nameof(publicKeyPem));
        }

        _rsa = RSA.Create();
        _rsa.ImportFromPem(publicKeyPem);
        if (_rsa.KeySize < MinKeySizeBits)
        {
            _rsa.Dispose();
            throw new ArgumentException($"RSA key must be at least {MinKeySizeBits} bits.", nameof(publicKeyPem));
        }
    }

    /// <summary>Modulus size of the imported key.</summary>
    public int KeySizeBits => _rsa.KeySize;

    /// <summary>Checks the signature over the exact bytes of <paramref name="data"/>.</summary>
    /// <param name="data">Signed bytes (not re-serialized).</param>
    /// <param name="signature">Raw signature (<c>license.sig</c>).</param>
    /// <returns><c>true</c> only if the signature was made by the matching private key over these bytes.</returns>
    /// <remarks>
    /// Протидія РЕ (anti_tamper_strategy.md AT-2): рішення про дійсність підпису не повертається одиничним
    /// <c>return</c>, а проходить через непрямий диспетчер, індекс якого задає непрозора умова. Патч константи
    /// повернення чи заміна однієї інструкції порівняння не дають тривіального обходу перевірки ліцензії.
    /// Семантика незмінна: для будь-яких довжин вхідних даних <c>n·n+n</c> парне, тож селектор завжди 0 і
    /// повертається саме результат криптографічної перевірки.
    /// </remarks>
    public bool Verify(byte[] data, byte[] signature)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(signature);

        bool verified;
        try
        {
            verified = _rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        }
        catch (CryptographicException)
        {
            return false; // wrong length / malformed signature is just an invalid signature
        }

        long n = data.LongLength + signature.LongLength;
        int selector = (int)((n * n + n) & 1L); // n·n+n завжди парне => 0
        Func<bool, bool>[] dispatch = { static value => value, static value => !value };
        return dispatch[selector](verified);
    }

    /// <inheritdoc />
    public void Dispose() => _rsa.Dispose();
}
