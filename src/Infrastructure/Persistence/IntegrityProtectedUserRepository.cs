using System.Collections.Concurrent;
using SecureVault.Identity.Domain.Entity;
using SecureVault.Identity.Domain.Enum;
using SecureVault.Identity.Domain.OutsourceContract;
using SecureVault.Identity.Domain.ValueObject;
using SecureVault.Infrastructure.Cryptography.Integrity;
using SecureVault.Infrastructure.Exception;

namespace SecureVault.Infrastructure.Persistence;

/// <summary>Row of the <c>Accounts</c> table as persisted, with the I-4 record MAC.</summary>
/// <param name="UserId">User identifier (I-4).</param>
/// <param name="Username">Normalized login (I-4).</param>
/// <param name="PasswordHash">Argon2id PHC string (I-4).</param>
/// <param name="Role">Role name: <c>User</c>, <c>Administrator</c> (I-4).</param>
/// <param name="Status">Status name: <c>Active</c>, <c>Locked</c> (I-4, as the lock flag).</param>
/// <param name="MfaEnabled">Second factor flag (I-4).</param>
/// <param name="EncryptedTotpSecret">TOTP secret, already AES-GCM protected by <c>AesSecretProtector</c>.</param>
/// <param name="CreatedAtUtc">Creation time (I-10).</param>
/// <param name="IntegrityMac">HMAC-SHA256 of the protected fields.</param>
/// <param name="MacKeyVersion">Master key version of the MAC key.</param>
public sealed record AccountRow(
    Guid UserId,
    string Username,
    string PasswordHash,
    string Role,
    string Status,
    bool MfaEnabled,
    string? EncryptedTotpSecret,
    DateTime CreatedAtUtc,
    byte[] IntegrityMac,
    int MacKeyVersion)
{
    /// <inheritdoc />
    public override string ToString() => $"AccountRow {{ UserId = {UserId}, Role = {Role}, Status = {Status} }}";
}

/// <summary>In-memory stand-in for the <c>Accounts</c> table; <see cref="Rows"/> is the attack surface of A5 in tests.</summary>
public sealed class AccountTable
{
    /// <summary>Stored rows by user id.</summary>
    public ConcurrentDictionary<Guid, AccountRow> Rows { get; } = new();
}

/// <summary>
/// <see cref="IUserRepository"/> with I-4 (integrity_strategy.md): HMAC-SHA256 over id, login, role, lock flag,
/// password hash and MFA flag, verified on every load — login, the per-request lock check and token issuing.
/// Detects self-promotion to Administrator, unlocking, password-hash replacement and disabling TOTP in the DB (T-43, T-20).
/// </summary>
public sealed class IntegrityProtectedUserRepository : IUserRepository
{
    private readonly AccountTable _table;
    private readonly AccountRecordIntegrity _integrity;

    /// <summary>Creates the repository.</summary>
    /// <param name="table">Backing table.</param>
    /// <param name="integrity">I-4 MAC service.</param>
    public IntegrityProtectedUserRepository(AccountTable table, AccountRecordIntegrity integrity)
    {
        ArgumentNullException.ThrowIfNull(table);
        ArgumentNullException.ThrowIfNull(integrity);
        _table = table;
        _integrity = integrity;
    }

    /// <inheritdoc />
    /// <exception cref="IntegrityViolationException">Stored row was modified.</exception>
    public Task<UserAccount?> GetByUsernameAsync(UsernameVO username, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(username);
        AccountRow? row = _table.Rows.Values.FirstOrDefault(r => r.Username == username.Value);
        return Task.FromResult<UserAccount?>(row is null ? null : Load(row));
    }

    /// <inheritdoc />
    /// <exception cref="IntegrityViolationException">Stored row was modified.</exception>
    public Task<UserAccount?> GetByIdAsync(UserIdVO id, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(id);
        return Task.FromResult<UserAccount?>(_table.Rows.TryGetValue(id.Value, out AccountRow? row) ? Load(row) : null);
    }

    /// <inheritdoc />
    public Task<bool> ExistsByUsernameAsync(UsernameVO username, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(username);
        return Task.FromResult(_table.Rows.Values.Any(r => r.Username == username.Value));
    }

    /// <inheritdoc />
    /// <exception cref="InvalidOperationException">Account with this id already exists.</exception>
    public Task AddAsync(UserAccount account, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(account);
        if (!_table.Rows.TryAdd(account.Id.Value, ToRow(account)))
        {
            throw new InvalidOperationException("Account already exists.");
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    /// <remarks>MAC is recomputed on every change (password, lock, MFA).</remarks>
    public Task UpdateAsync(UserAccount account, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(account);
        _table.Rows[account.Id.Value] = ToRow(account);
        return Task.CompletedTask;
    }

    private AccountRow ToRow(UserAccount account)
    {
        MacTag tag = _integrity.Protect(Fields(
            account.Id.Value, account.Username.Value, account.Role.ToString(),
            account.Status.ToString(), account.PasswordHash.Value, account.MfaEnabled));

        return new AccountRow(
            account.Id.Value,
            account.Username.Value,
            account.PasswordHash.Value,
            account.Role.ToString(),
            account.Status.ToString(),
            account.MfaEnabled,
            account.EncryptedTotpSecret,
            UtcTime.Normalize(account.CreatedAtUtc),
            tag.Mac,
            tag.MacKeyVersion);
    }

    private UserAccount Load(AccountRow row)
    {
        _integrity.Verify(
            Fields(row.UserId, row.Username, row.Role, row.Status, row.PasswordHash, row.MfaEnabled),
            new MacTag(row.IntegrityMac, row.MacKeyVersion));

        return UserAccount.Restore(
            UserIdVO.From(row.UserId),
            UsernameVO.Create(row.Username),
            PasswordHashVO.FromHash(row.PasswordHash),
            System.Enum.Parse<UserRole>(row.Role),
            System.Enum.Parse<AccountStatus>(row.Status),
            row.MfaEnabled,
            row.EncryptedTotpSecret,
            row.CreatedAtUtc);
    }

    private static AccountRecordFields Fields(
        Guid userId, string username, string role, string status, string passwordHash, bool mfaEnabled)
        => new(userId, username, role, IsLocked: status != nameof(AccountStatus.Active), passwordHash, mfaEnabled);
}
