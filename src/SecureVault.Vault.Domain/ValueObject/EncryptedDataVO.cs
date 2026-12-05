using SecureVault.SharedKernel.Abstracts;
using SecureVault.Vault.Domain.Exception;
using SecureVault.Vault.Domain.Exception.Registry;

namespace SecureVault.Vault.Domain.ValueObject;

/// <summary>
/// Результат envelope-шифрування AES-256-GCM (crypto_strategy.md, розд. 6). Відкритих даних не містить.
/// </summary>
/// <remarks>
/// Invariants:
/// <list type="bullet">
/// <item>Іммутабельний (захисні копії масивів).</item>
/// <item><c>Ciphertext</c> не порожній; <c>Nonce</c>/<c>DekNonce</c> — 12 байт; <c>Tag</c>/<c>DekTag</c> — 16 байт;
/// <c>WrappedDek</c> — 32 байти; <c>KeyVersion</c> &gt; 0.</item>
/// <item><see cref="ToString"/> не розкриває вмісту.</item>
/// </list>
/// </remarks>
public sealed class EncryptedDataVO : AValueObject
{
    /// <summary>Алгоритм.</summary>
    public const string Algorithm = "AES-256-GCM";

    private readonly byte[] _ciphertext;
    private readonly byte[] _nonce;
    private readonly byte[] _tag;
    private readonly byte[] _wrappedDek;
    private readonly byte[] _dekNonce;
    private readonly byte[] _dekTag;

    /// <exception cref="InvalidSecretDataException">Порушено будь-який інваріант.</exception>
    public EncryptedDataVO(byte[] ciphertext, byte[] nonce, byte[] tag, byte[] wrappedDek, byte[] dekNonce, byte[] dekTag, int keyVersion)
    {
        if (ciphertext is not { Length: > 0 }
            || nonce is not { Length: 12 } || dekNonce is not { Length: 12 }
            || tag is not { Length: 16 } || dekTag is not { Length: 16 }
            || wrappedDek is not { Length: 32 } || keyVersion <= 0)
        {
            throw new InvalidSecretDataException(VaultExceptionRegistry.InvalidEncryptedData);
        }

        _ciphertext = (byte[])ciphertext.Clone();
        _nonce = (byte[])nonce.Clone();
        _tag = (byte[])tag.Clone();
        _wrappedDek = (byte[])wrappedDek.Clone();
        _dekNonce = (byte[])dekNonce.Clone();
        _dekTag = (byte[])dekTag.Clone();
        KeyVersion = keyVersion;
    }

    public byte[] Ciphertext => (byte[])_ciphertext.Clone();
    public byte[] Nonce => (byte[])_nonce.Clone();
    public byte[] Tag => (byte[])_tag.Clone();
    public byte[] WrappedDek => (byte[])_wrappedDek.Clone();
    public byte[] DekNonce => (byte[])_dekNonce.Clone();
    public byte[] DekTag => (byte[])_dekTag.Clone();

    /// <summary>Версія майстер-ключа.</summary>
    public int KeyVersion { get; }

    /// <summary>
    /// Чи захищає <paramref name="other"/> той самий шифротекст вмісту (<c>Ciphertext</c>, <c>Nonce</c>, <c>Tag</c>).
    /// Використовується при ротації: змінитися може лише загорнутий ключ даних і версія ключа.
    /// </summary>
    public bool HasSamePayloadAs(EncryptedDataVO other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return _ciphertext.AsSpan().SequenceEqual(other._ciphertext)
            && _nonce.AsSpan().SequenceEqual(other._nonce)
            && _tag.AsSpan().SequenceEqual(other._tag);
    }

    /// <inheritdoc />
    protected override IEnumerable<object?> GetEqualityComponents()
    {
        yield return Convert.ToBase64String(_ciphertext);
        yield return Convert.ToBase64String(_nonce);
        yield return Convert.ToBase64String(_tag);
        yield return Convert.ToBase64String(_wrappedDek);
        yield return KeyVersion;
    }

    /// <inheritdoc />
    public override string ToString() => $"EncryptedData({Algorithm}, v{KeyVersion}, ***)";
}
