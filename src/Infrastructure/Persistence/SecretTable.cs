using System.Collections.Concurrent;

namespace SecureVault.Infrastructure.Persistence;

/// <summary>
/// Row of the <c>Secrets</c> table exactly as persisted: plain columns, the AES-GCM envelope (I-1)
/// and the record MAC (I-2). Contains no plaintext and no keys.
/// </summary>
/// <param name="SecretId">Secret identifier.</param>
/// <param name="OwnerId">Owner identifier (I-2).</param>
/// <param name="Name">Display name (not cryptographically protected, I-10).</param>
/// <param name="Status">Status name in upper case: <c>ACTIVE</c>, <c>REVOKED</c>, <c>EXPIRED</c> (I-2).</param>
/// <param name="CreatedAtUtc">Creation time (I-10).</param>
/// <param name="ExpiresAtUtc">Expiration time or null (I-2).</param>
/// <param name="Ciphertext">Encrypted payload (I-1).</param>
/// <param name="Nonce">Payload nonce.</param>
/// <param name="Tag">Payload GCM tag.</param>
/// <param name="WrappedDek">DEK wrapped with the KEK.</param>
/// <param name="DekNonce">DEK nonce.</param>
/// <param name="DekTag">DEK GCM tag.</param>
/// <param name="KeyVersion">Master key version of the envelope (I-2).</param>
/// <param name="IntegrityMac">HMAC-SHA256 of the protected metadata (I-2).</param>
/// <param name="MacKeyVersion">Master key version of the MAC key.</param>
public sealed record SecretRow(
    Guid SecretId,
    Guid OwnerId,
    string Name,
    string Status,
    DateTime CreatedAtUtc,
    DateTime? ExpiresAtUtc,
    byte[] Ciphertext,
    byte[] Nonce,
    byte[] Tag,
    byte[] WrappedDek,
    byte[] DekNonce,
    byte[] DekTag,
    int KeyVersion,
    byte[] IntegrityMac,
    int MacKeyVersion)
{
    /// <inheritdoc />
    public override string ToString() => $"SecretRow {{ SecretId = {SecretId}, Status = {Status}, KeyVersion = {KeyVersion} }}";
}

/// <summary>
/// In-memory stand-in for the <c>Secrets</c> database table. <see cref="Rows"/> is deliberately public:
/// it is the attack surface of threat actor A5 (direct write access to the DB / backup), which tests use
/// to tamper with stored data the way an attacker would — bypassing the domain and the repository.
/// </summary>
public sealed class SecretTable
{
    /// <summary>Stored rows by secret id.</summary>
    public ConcurrentDictionary<Guid, SecretRow> Rows { get; } = new();
}
