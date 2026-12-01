using System.Buffers.Binary;
using System.Text;

namespace SecureVault.Infrastructure.Cryptography.Integrity;

/// <summary>
/// Unambiguous byte encoding for MAC / AAD input: a domain label followed by fields,
/// each prefixed with its 4-byte big-endian length. Thus ("ab","c") and ("a","bc") never collide.
/// </summary>
public sealed class CanonicalEncoder
{
    private readonly MemoryStream _buffer = new();

    /// <summary>Starts an encoding with a domain-separation label.</summary>
    /// <param name="domainLabel">Versioned label, e.g. <c>SVS.Vault.SecretRecord.v1</c>.</param>
    public CanonicalEncoder(string domainLabel)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(domainLabel);
        AddString(domainLabel);
    }

    /// <summary>Appends raw bytes.</summary>
    /// <param name="value">Field value.</param>
    public CanonicalEncoder AddBytes(ReadOnlySpan<byte> value)
    {
        Span<byte> length = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(length, value.Length);
        _buffer.Write(length);
        _buffer.Write(value);
        return this;
    }

    /// <summary>Appends a UTF-8 string.</summary>
    /// <param name="value">Field value.</param>
    public CanonicalEncoder AddString(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return AddBytes(Encoding.UTF8.GetBytes(value));
    }

    /// <summary>Appends a GUID (16 bytes).</summary>
    /// <param name="value">Field value.</param>
    public CanonicalEncoder AddGuid(Guid value) => AddBytes(value.ToByteArray());

    /// <summary>Appends an optional GUID; <c>null</c> is encoded as an empty field.</summary>
    /// <param name="value">Field value.</param>
    public CanonicalEncoder AddOptionalGuid(Guid? value) =>
        value.HasValue ? AddGuid(value.Value) : AddBytes(ReadOnlySpan<byte>.Empty);

    /// <summary>Appends a 64-bit integer (big-endian).</summary>
    /// <param name="value">Field value.</param>
    public CanonicalEncoder AddInt64(long value)
    {
        Span<byte> bytes = stackalloc byte[sizeof(long)];
        BinaryPrimitives.WriteInt64BigEndian(bytes, value);
        return AddBytes(bytes);
    }

    /// <summary>Appends a 32-bit integer (big-endian).</summary>
    /// <param name="value">Field value.</param>
    public CanonicalEncoder AddInt32(int value)
    {
        Span<byte> bytes = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(bytes, value);
        return AddBytes(bytes);
    }

    /// <summary>Appends a boolean (one byte).</summary>
    /// <param name="value">Field value.</param>
    public CanonicalEncoder AddBool(bool value) => AddBytes(new[] { value ? (byte)1 : (byte)0 });

    /// <summary>Appends a UTC timestamp as ticks.</summary>
    /// <param name="value">UTC time.</param>
    /// <exception cref="ArgumentException">Kind is not UTC.</exception>
    public CanonicalEncoder AddUtc(DateTime value)
    {
        if (value.Kind != DateTimeKind.Utc)
        {
            throw new ArgumentException("Timestamp must be UTC.", nameof(value));
        }

        return AddInt64(value.Ticks);
    }

    /// <summary>Appends an optional UTC timestamp; <c>null</c> is encoded as an empty field.</summary>
    /// <param name="value">UTC time or null.</param>
    public CanonicalEncoder AddOptionalUtc(DateTime? value) =>
        value.HasValue ? AddUtc(value.Value) : AddBytes(ReadOnlySpan<byte>.Empty);

    /// <summary>Returns the encoded bytes.</summary>
    public byte[] ToArray() => _buffer.ToArray();
}
