using SecureVault.Infrastructure.Exception;

namespace SecureVault.Infrastructure.Cryptography.Integrity;

/// <summary>Security-relevant fields of an Identity account protected by I-4.</summary>
/// <param name="UserId">Internal user identifier.</param>
/// <param name="Username">Login.</param>
/// <param name="Role">Role name (<c>User</c>, <c>Administrator</c>).</param>
/// <param name="IsLocked">Lock status.</param>
/// <param name="PasswordHash">Argon2id hash string (PHC format).</param>
/// <param name="TotpEnabled">Whether the second factor is enabled.</param>
public sealed record AccountRecordFields(
    Guid UserId,
    string Username,
    string Role,
    bool IsLocked,
    string PasswordHash,
    bool TotpEnabled);

/// <summary>
/// I-4: HMAC-SHA256 over role, lock status, password hash and MFA flag.
/// Detects direct DB changes such as self-promotion to Administrator, unlocking, password hash replacement
/// or disabling TOTP (T-43, T-20).
/// </summary>
public sealed class AccountRecordIntegrity : ARecordIntegrity<AccountRecordFields>
{
    private const string DomainLabel = "SVS.Identity.Account.v1";

    /// <summary>Creates the service.</summary>
    /// <param name="keys">Derived key provider.</param>
    public AccountRecordIntegrity(IIntegrityKeyProvider keys)
        : base(keys)
    {
    }

    /// <inheritdoc />
    protected override string KeyPurpose => IntegrityKeyPurpose.AccountMac;

    /// <inheritdoc />
    protected override IntegritySubject Subject => IntegritySubject.AccountRecord;

    /// <inheritdoc />
    protected override byte[] Encode(AccountRecordFields record) =>
        new CanonicalEncoder(DomainLabel)
            .AddGuid(record.UserId)
            .AddString(record.Username)
            .AddString(record.Role)
            .AddBool(record.IsLocked)
            .AddString(record.PasswordHash)
            .AddBool(record.TotpEnabled)
            .ToArray();
}
