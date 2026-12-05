using SecureVault.Infrastructure.Cryptography.Integrity;
using SecureVault.Infrastructure.Exception;
using SecureVault.Infrastructure.Persistence;
using SecureVault.Infrastructure.Tests.Cryptography;
using SecureVault.Vault.Application.Command;
using SecureVault.Vault.Domain.ValueObject;

namespace SecureVault.Infrastructure.Tests.Integrity;

/// <summary>
/// Secrets: normal operation passes; a direct DB modification (actor A5) is detected before any data
/// is returned, the operation is denied and the denial is written to the audit chain with reason <c>SVS.INF.10</c>.
/// </summary>
public class SecretTamperingScenariosTests
{
    private const string IntegrityCode = "SVS.INF.10";
    private readonly IntegrityTestHost _host = new();

    [Fact]
    public async Task Untouched_StoreAndRead_Succeeds_AndAuditChainVerifies()
    {
        Guid id = await _host.StoreAsync(_host.Alice, "postgres://app:s3cr3t@db");

        Assert.Equal("postgres://app:s3cr3t@db", await _host.ReadAsync(_host.Alice, id));
        Assert.Equal(MacTag.SizeBytes, _host.SecretTable.Rows[id].IntegrityMac.Length);
        _host.Audit.VerifyChain(_host.Audit.Checkpoint());
    }

    [Fact]
    public async Task RevokedSecret_ReactivatedInDb_IsDetected_AndDenialIsAudited()
    {
        Guid id = await _host.StoreAsync(_host.Alice, "api-key-123");
        await _host.As(_host.Alice).Revoke.ExecuteAsync(new RevokeSecretAC(id));

        _host.TamperSecret(id, row => row with { Status = "ACTIVE" }); // T-36: REVOKED → ACTIVE

        var ex = await Assert.ThrowsAsync<IntegrityViolationException>(() => _host.ReadAsync(_host.Alice, id));
        Assert.Equal(IntegritySubject.SecretRecord, ex.Subject);
        Assert.Equal("Accessed", _host.LastAudit.Action);
        Assert.Equal("Denied", _host.LastAudit.Result);
        Assert.Equal(IntegrityCode, _host.LastAudit.ReasonCode);
        _host.Audit.VerifyChain(_host.Audit.Checkpoint()); // the denial itself is chained correctly
    }

    public static TheoryData<string> MetadataTamperings => new() { "owner", "expiry-extended", "expiry-removed", "key-version" };

    [Theory]
    [MemberData(nameof(MetadataTamperings))]
    public async Task ProtectedMetadata_ChangedInDb_IsDetected(string tampering)
    {
        Guid id = await _host.StoreAsync(_host.Alice, "token", IntegrityTestHost.Now.AddDays(1));
        _host.TamperSecret(id, row => tampering switch
        {
            "owner" => row with { OwnerId = _host.Bob.Id.Value },               // T-35: steal ownership
            "expiry-extended" => row with { ExpiresAtUtc = row.ExpiresAtUtc!.Value.AddYears(10) },
            "expiry-removed" => row with { ExpiresAtUtc = null },
            _ => row with { KeyVersion = row.KeyVersion + 1 },
        });

        var reader = tampering == "owner" ? _host.Bob : _host.Alice;
        var ex = await Assert.ThrowsAsync<IntegrityViolationException>(() => _host.ReadAsync(reader, id));
        Assert.Equal(IntegritySubject.SecretRecord, ex.Subject);
    }

    [Fact]
    public async Task Forged_MacComputedWithoutServerKey_IsRejected()
    {
        Guid id = await _host.StoreAsync(_host.Alice, "secret");
        await _host.As(_host.Alice).Revoke.ExecuteAsync(new RevokeSecretAC(id));

        // The attacker knows the algorithm and the format but not K_record.
        var attackerMac = new SecretRecordIntegrity(TestKeys.Provider());
        _host.TamperSecret(id, row =>
        {
            MacTag forged = attackerMac.Protect(new SecretRecordFields(row.SecretId, row.OwnerId, "ACTIVE", row.ExpiresAtUtc, row.KeyVersion));
            return row with { Status = "ACTIVE", IntegrityMac = forged.Mac, MacKeyVersion = forged.MacKeyVersion };
        });

        await Assert.ThrowsAsync<IntegrityViolationException>(() => _host.ReadAsync(_host.Alice, id));
    }

    [Fact]
    public async Task CiphertextByte_ChangedInDb_IsDetectedByGcmTag_AndNoPlaintextReturned()
    {
        Guid id = await _host.StoreAsync(_host.Alice, "2026_kbzi-23-1_Kaliy_Kostia");
        _host.TamperSecret(id, row => row with { Ciphertext = TestKeys.Flip(row.Ciphertext) });

        var ex = await Assert.ThrowsAsync<IntegrityViolationException>(() => _host.ReadAsync(_host.Alice, id));
        Assert.Equal(IntegritySubject.SecretPayload, ex.Subject);
        Assert.Equal(IntegrityCode, _host.LastAudit.ReasonCode);
    }

    [Fact]
    public async Task Listing_FailsAsAWhole_WhenAnyRowIsForged()
    {
        await _host.StoreAsync(_host.Alice, "a");
        Guid victim = await _host.StoreAsync(_host.Alice, "b");
        _host.TamperSecret(victim, row => row with { OwnerId = _host.Bob.Id.Value });

        await Assert.ThrowsAsync<IntegrityViolationException>(() => _host.Secrets.ListAllAsync());
    }

    [Fact]
    public async Task LegitimateUpdate_RecomputesMac()
    {
        Guid id = await _host.StoreAsync(_host.Alice, "v1");
        byte[] macBefore = _host.SecretTable.Rows[id].IntegrityMac;

        await _host.As(_host.Alice).Revoke.ExecuteAsync(new RevokeSecretAC(id));

        SecretRow after = _host.SecretTable.Rows[id];
        Assert.Equal("REVOKED", after.Status);
        Assert.NotEqual(macBefore, after.IntegrityMac);
        Assert.NotNull(await _host.Secrets.GetByIdAsync(SecretIdVO.From(id)));
    }
}
