using SecureVault.Infrastructure.Cryptography.Integrity;
using SecureVault.Infrastructure.Exception;

namespace SecureVault.Infrastructure.Tests.Cryptography;

/// <summary>I-3: editing, deleting, reordering or truncating audit records is detected (T-40).</summary>
public class AuditChainIntegrityTests
{
    private readonly AuditChainIntegrity _chain = new(TestKeys.Provider());

    private List<ChainedAuditEntry> BuildChain(int count)
    {
        var result = new List<ChainedAuditEntry>();
        string[] actions = ["STORED", "ACCESSED", "ACCESSED", "REVOKED", "ACCESS_DENIED"];
        for (int i = 1; i <= count; i++)
        {
            var entry = new AuditEntryFields(
                i,
                Guid.NewGuid(),
                Guid.NewGuid(),
                Actor: "6f1c2e0a-0000-0000-0000-000000000001",
                Action: actions[(i - 1) % actions.Length],
                Result: "SUCCESS",
                PerformedAtUtc: new DateTime(2026, 11, 6, 10, 0, i, DateTimeKind.Utc),
                CorrelationId: $"req-{i}");
            result.Add(new ChainedAuditEntry(entry, _chain.Append(entry, result.LastOrDefault())));
        }

        return result;
    }

    [Fact]
    public void VerifyChain_Passes_ForUntouchedLog()
    {
        var log = BuildChain(5);

        _chain.VerifyChain(log, new AuditChainCheckpoint(5, log[4].Tag.Mac));
    }

    [Fact]
    public void VerifyChain_Fails_WhenRecordEdited()
    {
        var log = BuildChain(5);
        log[2] = log[2] with { Entry = log[2].Entry with { Action = "STORED" } };

        var ex = Assert.Throws<IntegrityViolationException>(() => _chain.VerifyChain(log));
        Assert.Equal(3, ex.BrokenSequence);
    }

    [Fact]
    public void VerifyChain_Fails_WhenRecordDeleted()
    {
        var log = BuildChain(5);
        log.RemoveAt(3);

        var ex = Assert.Throws<IntegrityViolationException>(() => _chain.VerifyChain(log));
        Assert.Equal(4, ex.BrokenSequence);
    }

    [Fact]
    public void VerifyChain_Fails_WhenDeletedAndSequenceRenumbered()
    {
        var log = BuildChain(5);
        log.RemoveAt(3);
        log[3] = log[3] with { Entry = log[3].Entry with { Sequence = 4 } };

        var ex = Assert.Throws<IntegrityViolationException>(() => _chain.VerifyChain(log));
        Assert.Equal(4, ex.BrokenSequence);
    }

    [Fact]
    public void VerifyChain_Fails_WhenRecordsReordered()
    {
        var log = BuildChain(5);
        (log[1], log[2]) = (log[2], log[1]);

        Assert.Throws<IntegrityViolationException>(() => _chain.VerifyChain(log));
    }

    [Fact]
    public void VerifyChain_Fails_WhenTailTruncatedBelowCheckpoint()
    {
        var log = BuildChain(5);
        var checkpoint = new AuditChainCheckpoint(5, log[4].Tag.Mac);
        log.RemoveRange(3, 2);

        var ex = Assert.Throws<IntegrityViolationException>(() => _chain.VerifyChain(log, checkpoint));
        Assert.Equal(4, ex.BrokenSequence);
    }

    [Fact]
    public void VerifyChain_Fails_WhenAttackerRebuildsChainWithOwnKey()
    {
        var log = BuildChain(4); // record 4 = REVOKED, which the attacker wants to hide
        var attacker = new AuditChainIntegrity(TestKeys.Provider());
        var forged = new List<ChainedAuditEntry>();
        foreach (var item in log.Where(e => e.Entry.Action != "REVOKED"))
        {
            forged.Add(new ChainedAuditEntry(item.Entry, attacker.Append(item.Entry, forged.LastOrDefault())));
        }

        Assert.Throws<IntegrityViolationException>(() => _chain.VerifyChain(forged));
    }

    [Fact]
    public void Append_Rejects_SequenceGap()
    {
        var log = BuildChain(2);
        var next = log[1].Entry with { Sequence = 5 };

        Assert.Throws<ArgumentException>(() => _chain.Append(next, log[1]));
    }
}
