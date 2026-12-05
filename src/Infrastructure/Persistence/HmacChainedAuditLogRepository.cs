using SecureVault.Infrastructure.Cryptography.Integrity;
using SecureVault.Infrastructure.Exception;
using SecureVault.Vault.Domain.Entity;
using SecureVault.Vault.Domain.OutsourceContract;

namespace SecureVault.Infrastructure.Persistence;

/// <summary>
/// In-memory stand-in for the append-only <c>AuditLog</c> table. <see cref="Rows"/> is public on purpose:
/// it is what threat actor A5 can edit directly; tests use it to delete / edit / reorder records.
/// </summary>
public sealed class AuditTable
{
    /// <summary>Stored records ordered by <c>Sequence</c>.</summary>
    public List<ChainedAuditEntry> Rows { get; } = new();
}

/// <summary>
/// <see cref="IVaultAuditLogRepository"/> with I-3 (integrity_strategy.md): each record gets the next gap-free
/// <c>Sequence</c> and <c>Mac_n = HMAC(K_audit, Mac_{n-1} ‖ record_n)</c>. <see cref="VerifyChain"/> is run by the
/// daily background check and before an audit export; it reports the first broken sequence number.
/// </summary>
public sealed class HmacChainedAuditLogRepository : IVaultAuditLogRepository
{
    /// <summary>Correlation id is not yet propagated from the transport layer.</summary>
    private const string NoCorrelation = "";

    private readonly AuditTable _table;
    private readonly AuditChainIntegrity _chain;
    private readonly object _sync = new();

    /// <summary>Creates the repository.</summary>
    /// <param name="table">Backing table.</param>
    /// <param name="chain">I-3 chain MAC service.</param>
    public HmacChainedAuditLogRepository(AuditTable table, AuditChainIntegrity chain)
    {
        ArgumentNullException.ThrowIfNull(table);
        ArgumentNullException.ThrowIfNull(chain);
        _table = table;
        _chain = chain;
    }

    /// <inheritdoc />
    public Task AppendAsync(AuditLog record, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        lock (_sync) // head read + append must be atomic, otherwise two records would share a sequence
        {
            ChainedAuditEntry? head = _table.Rows.Count == 0 ? null : _table.Rows[^1];
            var entry = new AuditEntryFields(
                (head?.Entry.Sequence ?? 0) + 1,
                record.Id.Value,
                record.SecretId?.Value,
                record.Actor,
                record.Action.ToString(),
                record.Result.ToString(),
                UtcTime.Normalize(record.PerformedAtUtc),
                NoCorrelation,
                record.ReasonCode);
            _table.Rows.Add(new ChainedAuditEntry(entry, _chain.Append(entry, head)));
        }

        return Task.CompletedTask;
    }

    /// <summary>
    /// Current chain head, to be published outside the DB (technical log) every 100 records and hourly;
    /// lets <see cref="VerifyChain"/> detect truncation of the tail.
    /// </summary>
    /// <returns>Head checkpoint or <c>null</c> for an empty log.</returns>
    public AuditChainCheckpoint? Checkpoint()
    {
        lock (_sync)
        {
            return _table.Rows.Count == 0
                ? null
                : new AuditChainCheckpoint(_table.Rows[^1].Entry.Sequence, (byte[])_table.Rows[^1].Tag.Mac.Clone());
        }
    }

    /// <summary>Verifies the whole chain.</summary>
    /// <param name="checkpoint">Last published head, if any.</param>
    /// <exception cref="IntegrityViolationException">
    /// A record was edited, deleted, inserted, reordered or the tail was cut; <c>BrokenSequence</c> is the first bad one.
    /// The log is not "repaired" automatically — this is an incident (SP-9).
    /// </exception>
    public void VerifyChain(AuditChainCheckpoint? checkpoint = null)
    {
        List<ChainedAuditEntry> snapshot;
        lock (_sync)
        {
            snapshot = _table.Rows.ToList();
        }

        _chain.VerifyChain(snapshot, checkpoint);
    }
}
