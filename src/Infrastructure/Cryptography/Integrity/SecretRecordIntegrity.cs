using SecureVault.Infrastructure.Exception;

namespace SecureVault.Infrastructure.Cryptography.Integrity;

/// <summary>Security-relevant metadata of a <c>SecretItem</c> protected by I-2.</summary>
/// <param name="SecretId">Secret identifier.</param>
/// <param name="OwnerId">Owner identifier.</param>
/// <param name="Status">Status name (<c>ACTIVE</c>, <c>REVOKED</c>, <c>EXPIRED</c>).</param>
/// <param name="ExpiresAtUtc">Expiration time or null.</param>
/// <param name="KeyVersion">Encryption key version of the payload.</param>
public sealed record SecretRecordFields(
    Guid SecretId,
    Guid OwnerId,
    string Status,
    DateTime? ExpiresAtUtc,
    int KeyVersion);

/// <summary>
/// I-2: HMAC-SHA256 over owner, status, expiry and key version of a secret.
/// Detects direct DB changes such as <c>REVOKED → ACTIVE</c>, owner swap or expiry extension (T-36, T-35).
/// </summary>
public sealed class SecretRecordIntegrity : ARecordIntegrity<SecretRecordFields>
{
    private const string DomainLabel = "SVS.Vault.SecretRecord.v1";

    /// <summary>Creates the service.</summary>
    /// <param name="keys">Derived key provider.</param>
    public SecretRecordIntegrity(IIntegrityKeyProvider keys)
        : base(keys)
    {
    }

    /// <inheritdoc />
    protected override string KeyPurpose => IntegrityKeyPurpose.SecretRecordMac;

    /// <inheritdoc />
    protected override IntegritySubject Subject => IntegritySubject.SecretRecord;

    /// <inheritdoc />
    protected override byte[] Encode(SecretRecordFields record) =>
        new CanonicalEncoder(DomainLabel)
            .AddGuid(record.SecretId)
            .AddGuid(record.OwnerId)
            .AddString(record.Status)
            .AddOptionalUtc(record.ExpiresAtUtc)
            .AddInt32(record.KeyVersion)
            .ToArray();
}
