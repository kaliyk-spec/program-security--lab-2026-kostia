using SecureVault.Infrastructure.Cryptography;
using SecureVault.Infrastructure.Cryptography.Integrity;
using SecureVault.Infrastructure.Exception;

namespace SecureVault.Infrastructure.Tests.Cryptography;

/// <summary>I-2: direct DB modification of secret metadata is detected (T-36, T-35).</summary>
public class SecretRecordIntegrityTests
{
    private readonly SecretRecordIntegrity _integrity = new(TestKeys.Provider());

    private readonly SecretRecordFields _revoked = new(
        Guid.NewGuid(),
        Guid.NewGuid(),
        "REVOKED",
        new DateTime(2026, 12, 31, 0, 0, 0, DateTimeKind.Utc),
        1);

    [Fact]
    public void Verify_Passes_ForUnchangedRecord()
    {
        MacTag tag = _integrity.Protect(_revoked);

        _integrity.Verify(_revoked, tag);
        Assert.Equal(MacTag.SizeBytes, tag.Mac.Length);
    }

    public static TheoryData<string> Tamperings => new() { "status", "owner", "expiry-extended", "expiry-removed", "key-version" };

    [Theory]
    [MemberData(nameof(Tamperings))]
    public void Verify_Fails_WhenProtectedFieldChangedInDb(string tampering)
    {
        MacTag tag = _integrity.Protect(_revoked);
        SecretRecordFields tampered = tampering switch
        {
            "status" => _revoked with { Status = "ACTIVE" },
            "owner" => _revoked with { OwnerId = Guid.NewGuid() },
            "expiry-extended" => _revoked with { ExpiresAtUtc = _revoked.ExpiresAtUtc!.Value.AddYears(10) },
            "expiry-removed" => _revoked with { ExpiresAtUtc = null },
            _ => _revoked with { KeyVersion = 2 },
        };

        var ex = Assert.Throws<IntegrityViolationException>(() => _integrity.Verify(tampered, tag));
        Assert.Equal(IntegritySubject.SecretRecord, ex.Subject);
        Assert.Equal("SVS.INF.10", ex.FullCode);
    }

    [Fact]
    public void Verify_Fails_WhenStoredMacModified()
    {
        MacTag tag = _integrity.Protect(_revoked);

        Assert.Throws<IntegrityViolationException>(() => _integrity.Verify(_revoked, tag with { Mac = TestKeys.Flip(tag.Mac) }));
    }

    [Fact]
    public void Verify_Fails_WhenAttackerRecomputesMacWithoutServerKey()
    {
        SecretRecordFields forged = _revoked with { Status = "ACTIVE" };
        var attacker = new SecretRecordIntegrity(TestKeys.Provider()); // any key other than the server's

        Assert.Throws<IntegrityViolationException>(() => _integrity.Verify(forged, attacker.Protect(forged)));
    }

    [Fact]
    public void Verify_UsesKeyVersionStoredWithTag_AfterRotation()
    {
        var variables = TestKeys.RandomVariables(1, 2);
        var v1 = new SecretRecordIntegrity(new HkdfIntegrityKeyProvider(TestKeys.Store(variables, 1, 1, 2)));
        var v2 = new SecretRecordIntegrity(new HkdfIntegrityKeyProvider(TestKeys.Store(variables, 2, 1, 2)));

        MacTag oldTag = v1.Protect(_revoked);

        v2.Verify(_revoked, oldTag);
        Assert.Equal(2, v2.Protect(_revoked).MacKeyVersion);
    }
}
