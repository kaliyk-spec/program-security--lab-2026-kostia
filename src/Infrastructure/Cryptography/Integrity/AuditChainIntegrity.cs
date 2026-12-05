using System.Security.Cryptography;
using SecureVault.Infrastructure.Exception;

namespace SecureVault.Infrastructure.Cryptography.Integrity;

/// <summary>Audit record fields covered by the chain MAC (I-3).</summary>
/// <param name="Sequence">Gap-free sequence number starting at 1.</param>
/// <param name="AuditId">Record identifier.</param>
/// <param name="SecretId">Secret concerned, if any.</param>
/// <param name="Actor">User id or <c>SYSTEM</c>.</param>
/// <param name="Action">Audit action.</param>
/// <param name="Result">Operation result.</param>
/// <param name="PerformedAtUtc">UTC time.</param>
/// <param name="CorrelationId">Request correlation id.</param>
/// <param name="ReasonCode">Denial reason (e.g. <c>SVS.VAULT.1</c>, <c>SVS.INF.10</c>), if any.</param>
public sealed record AuditEntryFields(
    long Sequence,
    Guid AuditId,
    Guid? SecretId,
    string Actor,
    string Action,
    string Result,
    DateTime PerformedAtUtc,
    string CorrelationId,
    string? ReasonCode = null);

/// <summary>Audit record with its chain MAC as stored in the DB.</summary>
/// <param name="Entry">Record fields.</param>
/// <param name="Tag">Chain MAC.</param>
public sealed record ChainedAuditEntry(AuditEntryFields Entry, MacTag Tag);

/// <summary>Chain head published outside the DB (technical log), used to detect tail truncation.</summary>
/// <param name="Sequence">Sequence of the head record.</param>
/// <param name="Mac">MAC of the head record.</param>
public sealed record AuditChainCheckpoint(long Sequence, byte[] Mac);

/// <summary>
/// I-3: append-only audit protected by an HMAC chain <c>Mac_n = HMAC(K_audit, Mac_{n-1} ‖ entry_n)</c>.
/// Detects editing, deletion, insertion and reordering of records (T-40); with a checkpoint also truncation.
/// </summary>
public sealed class AuditChainIntegrity
{
    private const string DomainLabel = "SVS.Audit.Entry.v2"; // v2: ReasonCode is covered by the MAC
    private readonly IIntegrityKeyProvider _keys;

    /// <summary>Creates the service.</summary>
    /// <param name="keys">Derived key provider.</param>
    public AuditChainIntegrity(IIntegrityKeyProvider keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        _keys = keys;
    }

    /// <summary>Computes the MAC of a new record linked to the current chain head.</summary>
    /// <param name="entry">New record; its sequence must be head + 1.</param>
    /// <param name="head">Current last record, or null for the first one.</param>
    /// <exception cref="ArgumentException">Sequence does not follow the head.</exception>
    public MacTag Append(AuditEntryFields entry, ChainedAuditEntry? head)
    {
        ArgumentNullException.ThrowIfNull(entry);
        long expected = (head?.Entry.Sequence ?? 0) + 1;
        if (entry.Sequence != expected)
        {
            throw new ArgumentException("Audit sequence must follow the chain head.", nameof(entry));
        }

        int version = _keys.ActiveKeyVersion;
        return new MacTag(ComputeMac(entry, head?.Tag.Mac ?? GenesisMac(), version), version);
    }

    /// <summary>Verifies the whole chain in sequence order.</summary>
    /// <param name="entries">Records ordered by sequence, starting at 1.</param>
    /// <param name="checkpoint">Last published head; the chain must reach it with the same MAC.</param>
    /// <exception cref="IntegrityViolationException">Chain is broken; <c>BrokenSequence</c> is the first bad position.</exception>
    public void VerifyChain(IEnumerable<ChainedAuditEntry> entries, AuditChainCheckpoint? checkpoint = null)
    {
        ArgumentNullException.ThrowIfNull(entries);
        byte[] previousMac = GenesisMac();
        long expectedSequence = 1;

        foreach (ChainedAuditEntry item in entries)
        {
            if (item.Entry.Sequence != expectedSequence)
            {
                throw new IntegrityViolationException(IntegritySubject.AuditChain, expectedSequence);
            }

            byte[] mac = ComputeMac(item.Entry, previousMac, item.Tag.MacKeyVersion);
            bool checkpointMismatch = checkpoint is not null
                && checkpoint.Sequence == expectedSequence
                && !CryptographicOperations.FixedTimeEquals(mac, checkpoint.Mac);
            if (!CryptographicOperations.FixedTimeEquals(mac, item.Tag.Mac) || checkpointMismatch)
            {
                throw new IntegrityViolationException(IntegritySubject.AuditChain, expectedSequence);
            }

            previousMac = item.Tag.Mac;
            expectedSequence++;
        }

        if (checkpoint is not null && expectedSequence <= checkpoint.Sequence)
        {
            throw new IntegrityViolationException(IntegritySubject.AuditChain, expectedSequence);
        }
    }

    private static byte[] GenesisMac() => new byte[MacTag.SizeBytes];

    private byte[] ComputeMac(AuditEntryFields entry, byte[] previousMac, int version)
    {
        byte[] data = new CanonicalEncoder(DomainLabel)
            .AddBytes(previousMac)
            .AddInt64(entry.Sequence)
            .AddGuid(entry.AuditId)
            .AddOptionalGuid(entry.SecretId)
            .AddString(entry.Actor)
            .AddString(entry.Action)
            .AddString(entry.Result)
            .AddUtc(entry.PerformedAtUtc)
            .AddString(entry.CorrelationId)
            .AddBool(entry.ReasonCode is not null)
            .AddString(entry.ReasonCode ?? string.Empty)
            .ToArray();
        return HmacComputer.Compute(_keys, IntegrityKeyPurpose.AuditChain, version, data);
    }
}
