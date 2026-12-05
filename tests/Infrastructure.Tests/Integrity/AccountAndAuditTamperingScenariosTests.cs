using SecureVault.Identity.Domain.Entity;
using SecureVault.Identity.Domain.Enum;
using SecureVault.Identity.Domain.ValueObject;
using SecureVault.Infrastructure.Exception;
using SecureVault.Vault.Application.Command;

namespace SecureVault.Infrastructure.Tests.Integrity;

/// <summary>
/// Direct DB modification of Identity accounts (I-4) and of the Vault audit log (I-3) is detected;
/// legitimate changes recompute the MAC.
/// </summary>
public class AccountAndAuditTamperingScenariosTests
{
    private readonly IntegrityTestHost _host = new();

    [Fact]
    public async Task Account_Untouched_LoadsWithSameSecurityFields()
    {
        UserAccount? loaded = await _host.Users.GetByIdAsync(_host.Alice.Id);

        Assert.NotNull(loaded);
        Assert.Equal(UserRole.User, loaded.Role);
        Assert.True(loaded.MfaEnabled);
    }

    [Fact]
    public async Task Account_LegitimateLock_IsPersistedWithNewMac()
    {
        _host.Alice.Lock(_host.Bob.Id);
        await _host.Users.UpdateAsync(_host.Alice);

        UserAccount? loaded = await _host.Users.GetByUsernameAsync(UsernameVO.Create("alice"));
        Assert.True(loaded!.IsLocked);
    }

    public static TheoryData<string> AccountTamperings => new() { "promote-to-admin", "unlock", "replace-password-hash", "disable-mfa" };

    [Theory]
    [MemberData(nameof(AccountTamperings))]
    public async Task Account_SecurityFieldChangedInDb_IsDetectedOnLoad(string tampering)
    {
        if (tampering == "unlock")
        {
            _host.Alice.Lock(_host.Bob.Id);
            await _host.Users.UpdateAsync(_host.Alice);
        }

        _host.TamperAccount(_host.Alice, row => tampering switch
        {
            "promote-to-admin" => row with { Role = nameof(UserRole.Administrator) },   // T-43
            "unlock" => row with { Status = nameof(AccountStatus.Active) },              // T-21
            "replace-password-hash" => row with { PasswordHash = "$argon2id$v=19$m=65536,t=3,p=1$YXR0YWNrZXI$a25vd24" },
            _ => row with { MfaEnabled = false, EncryptedTotpSecret = null },
        });

        var ex = await Assert.ThrowsAsync<IntegrityViolationException>(() => _host.Users.GetByIdAsync(_host.Alice.Id));
        Assert.Equal(IntegritySubject.AccountRecord, ex.Subject);
    }

    [Fact]
    public async Task Account_PromotedInDb_CannotUseVault_AndAttemptIsAudited()
    {
        _host.TamperAccount(_host.Alice, row => row with { Role = nameof(UserRole.Administrator) });

        await Assert.ThrowsAsync<IntegrityViolationException>(() => _host.StoreAsync(_host.Alice, "x"));
        Assert.Equal(_host.Alice.Id.Value.ToString(), _host.LastAudit.Actor);
        Assert.Equal("Denied", _host.LastAudit.Result);
        Assert.Equal("SVS.INF.10", _host.LastAudit.ReasonCode);
    }

    [Fact]
    public async Task Audit_RecordDeletedFromDb_IsDetected_AtFirstBrokenSequence()
    {
        Guid id = await _host.StoreAsync(_host.Alice, "v");                              // seq 1
        await _host.ReadAsync(_host.Alice, id);                                         // seq 2
        await _host.As(_host.Alice).Revoke.ExecuteAsync(new RevokeSecretAC(id));         // seq 3
        var checkpoint = _host.Audit.Checkpoint();

        _host.AuditTable.Rows.RemoveAt(1); // hide the read

        var ex = Assert.Throws<IntegrityViolationException>(() => _host.Audit.VerifyChain(checkpoint));
        Assert.Equal(IntegritySubject.AuditChain, ex.Subject);
        Assert.Equal(2, ex.BrokenSequence);
    }

    [Fact]
    public async Task Audit_DenialRewrittenAsSuccess_IsDetected()
    {
        Guid id = await _host.StoreAsync(_host.Alice, "v");
        await Assert.ThrowsAnyAsync<SharedKernel.Abstracts.AVaultServiceException>(() => _host.ReadAsync(_host.Bob, id)); // seq 2: Denied

        _host.AuditTable.Rows[1] = _host.AuditTable.Rows[1] with
        {
            Entry = _host.AuditTable.Rows[1].Entry with { Result = "Success", ReasonCode = null },
        };

        var ex = Assert.Throws<IntegrityViolationException>(() => _host.Audit.VerifyChain());
        Assert.Equal(2, ex.BrokenSequence);
    }

    [Fact]
    public async Task Audit_TailTruncated_IsDetectedAgainstPublishedCheckpoint()
    {
        Guid id = await _host.StoreAsync(_host.Alice, "v");
        await _host.ReadAsync(_host.Alice, id);
        var checkpoint = _host.Audit.Checkpoint();

        _host.AuditTable.Rows.RemoveAt(_host.AuditTable.Rows.Count - 1);

        Assert.Throws<IntegrityViolationException>(() => _host.Audit.VerifyChain(checkpoint));
    }
}
