using SecureVault.Identity.Domain.ValueObject;
using SecureVault.Infrastructure.Cryptography.Integrity;
using SecureVault.Infrastructure.Exception;
using SecureVault.Vault.Domain.Entity;
using SecureVault.Vault.Domain.Enum;
using SecureVault.Vault.Domain.OutsourceContract;
using SecureVault.Vault.Domain.ValueObject;

namespace SecureVault.Infrastructure.Persistence;

/// <summary>
/// <see cref="ISecretRepository"/> with I-2 (integrity_strategy.md): every write stores an HMAC-SHA256 of
/// <c>OwnerId, Status, ExpiresAtUtc, KeyVersion</c>; every read verifies it <b>before</b> the entity is restored,
/// i.e. before any domain policy (ownership, status, expiry) sees the data.
/// </summary>
/// <remarks>
/// A row changed directly in the DB (e.g. <c>REVOKED → ACTIVE</c>, owner swap, expiry extension) raises
/// <see cref="IntegrityViolationException"/> (<c>SVS.INF.10</c>); use cases then deny the operation and audit it.
/// Listing fails as a whole if any row is invalid (fail securely, SP-4.5).
/// </remarks>
public sealed class IntegrityProtectedSecretRepository : ISecretRepository
{
    private readonly SecretTable _table;
    private readonly SecretRecordIntegrity _integrity;

    /// <summary>Creates the repository.</summary>
    /// <param name="table">Backing table.</param>
    /// <param name="integrity">I-2 MAC service (key from the master key store, never from the DB).</param>
    public IntegrityProtectedSecretRepository(SecretTable table, SecretRecordIntegrity integrity)
    {
        ArgumentNullException.ThrowIfNull(table);
        ArgumentNullException.ThrowIfNull(integrity);
        _table = table;
        _integrity = integrity;
    }

    /// <inheritdoc />
    /// <exception cref="IntegrityViolationException">Stored row was modified.</exception>
    public Task<SecretItem?> GetByIdAsync(SecretIdVO id, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(id);
        return Task.FromResult<SecretItem?>(_table.Rows.TryGetValue(id.Value, out SecretRow? row) ? Load(row) : null);
    }

    /// <inheritdoc />
    /// <exception cref="IntegrityViolationException">A stored row was modified.</exception>
    public Task<IReadOnlyList<SecretItem>> ListByOwnerAsync(UserIdVO ownerId, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(ownerId);
        // Filter after verification: an attacker could re-assign OwnerId in the DB.
        IReadOnlyList<SecretItem> result = LoadAll().Where(s => s.OwnerId == ownerId).ToList();
        return Task.FromResult(result);
    }

    /// <inheritdoc />
    /// <exception cref="IntegrityViolationException">A stored row was modified.</exception>
    public Task<IReadOnlyList<SecretItem>> ListAllAsync(CancellationToken ct = default)
        => Task.FromResult<IReadOnlyList<SecretItem>>(LoadAll());

    /// <inheritdoc />
    /// <exception cref="IntegrityViolationException">A stored row was modified.</exception>
    public Task<int> CountByOwnerAsync(UserIdVO ownerId, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(ownerId);
        return Task.FromResult(LoadAll().Count(s => s.OwnerId == ownerId));
    }

    /// <inheritdoc />
    /// <exception cref="InvalidOperationException">Secret with this id already exists.</exception>
    public Task AddAsync(SecretItem secret, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(secret);
        if (!_table.Rows.TryAdd(secret.Id.Value, ToRow(secret)))
        {
            throw new InvalidOperationException("Secret already exists.");
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    /// <remarks>MAC is recomputed on every change of status, owner, expiry or key version.</remarks>
    public Task UpdateAsync(SecretItem secret, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(secret);
        _table.Rows[secret.Id.Value] = ToRow(secret);
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task DeleteAsync(SecretIdVO id, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(id);
        _table.Rows.TryRemove(id.Value, out _);
        return Task.CompletedTask;
    }

    private List<SecretItem> LoadAll() => _table.Rows.Values.Select(Load).ToList();

    private SecretRow ToRow(SecretItem secret)
    {
        EncryptedDataVO payload = secret.EncryptedPayload;
        DateTime? expires = secret.ExpiresAtUtc is { } e ? UtcTime.Normalize(e) : null;
        string status = StatusName(secret.Status);

        MacTag tag = _integrity.Protect(new SecretRecordFields(
            secret.Id.Value, secret.OwnerId.Value, status, expires, payload.KeyVersion));

        return new SecretRow(
            secret.Id.Value,
            secret.OwnerId.Value,
            secret.Name.Value,
            status,
            UtcTime.Normalize(secret.CreatedAtUtc),
            expires,
            payload.Ciphertext,
            payload.Nonce,
            payload.Tag,
            payload.WrappedDek,
            payload.DekNonce,
            payload.DekTag,
            payload.KeyVersion,
            tag.Mac,
            tag.MacKeyVersion);
    }

    private SecretItem Load(SecretRow row)
    {
        // 1. Authenticate the stored metadata with the server key; nothing below runs for a forged row.
        _integrity.Verify(
            new SecretRecordFields(row.SecretId, row.OwnerId, row.Status, row.ExpiresAtUtc, row.KeyVersion),
            new MacTag(row.IntegrityMac, row.MacKeyVersion));

        // 2. Only now rebuild the aggregate. The payload itself is authenticated later by AES-GCM (I-1).
        return SecretItem.Restore(
            SecretIdVO.From(row.SecretId),
            UserIdVO.From(row.OwnerId),
            SecretNameVO.Create(row.Name),
            new EncryptedDataVO(row.Ciphertext, row.Nonce, row.Tag, row.WrappedDek, row.DekNonce, row.DekTag, row.KeyVersion),
            System.Enum.Parse<SecretStatus>(row.Status, ignoreCase: true),
            row.CreatedAtUtc,
            row.ExpiresAtUtc);
    }

    private static string StatusName(SecretStatus status) => status.ToString().ToUpperInvariant();
}
