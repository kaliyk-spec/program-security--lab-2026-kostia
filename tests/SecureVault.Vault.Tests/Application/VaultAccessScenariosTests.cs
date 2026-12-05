using SecureVault.Identity.Domain.Exception;
using SecureVault.Vault.Application.Command;
using SecureVault.Vault.Application.Dto;
using SecureVault.Vault.Application.Query;
using SecureVault.Vault.Domain.Enum;
using SecureVault.Vault.Domain.Exception;
using SecureVault.Vault.Domain.Exception.Registry;
using Xunit;
using static SecureVault.Vault.Tests.VaultTestHost;

namespace SecureVault.Vault.Tests.Application;

/// <summary>
/// Дозволені та заборонені сценарії TC-01…TC-18 з access_control.md (розд. 7), модуль Vault.
/// Кожен виклик іде одразу в сценарій (без UI та CLI): рішення про доступ приймається в Application/Domain,
/// тож результат не залежить від способу виклику операції (ЛР №5, п.9; SP-7.3.1).
/// TC-12, TC-14, TC-15 (модуль Identity) — у SecureVault.Identity.Tests.
/// </summary>
public sealed class VaultAccessScenariosTests
{
    private readonly VaultTestHost _host = new();

    [Fact]
    public async Task TC01_Owner_ReadsOwnActiveSecret_Allowed()
    {
        var id = await _host.StoreAsAsync(_host.Alice, "alice-db", "p@ssw0rd");

        using var content = await _host.As(_host.Alice).Get.ExecuteAsync(new GetSecretAQ(id));

        Assert.Equal("p@ssw0rd", Text(content.Value));
        Assert.Equal(AuditAction.Accessed, _host.Audit.Last.Action);
        Assert.Equal(AuditResult.Success, _host.Audit.Last.Result);
        Assert.Equal(_host.Alice.Id.Value.ToString(), _host.Audit.Last.Actor);
    }

    [Fact]
    public async Task TC02_User_ReadsForeignSecret_NotFound_AndAudited()
    {
        var aliceSecret = await _host.StoreAsAsync(_host.Alice, "alice-db", "p@ssw0rd");

        var ex = await Assert.ThrowsAsync<SecretNotFoundException>(
            () => _host.As(_host.Bob).Get.ExecuteAsync(new GetSecretAQ(aliceSecret)));

        Assert.Equal(VaultExceptionRegistry.SecretNotFound, ex.Code);
        Assert.Equal(AuditResult.Denied, _host.Audit.Last.Result);
        Assert.Equal(_host.Bob.Id.Value.ToString(), _host.Audit.Last.Actor);
        Assert.Equal(VaultExceptionRegistry.SecretNotFound, _host.Audit.Last.ReasonCode);
    }

    [Fact]
    public async Task TC03_ForeignAndNonExistentSecret_AreIndistinguishable()
    {
        var aliceSecret = await _host.StoreAsAsync(_host.Alice, "alice-db", "p@ssw0rd");
        _host.As(_host.Bob);

        var foreign = await Assert.ThrowsAsync<SecretNotFoundException>(
            () => _host.Get.ExecuteAsync(new GetSecretAQ(aliceSecret)));
        var missing = await Assert.ThrowsAsync<SecretNotFoundException>(
            () => _host.Get.ExecuteAsync(new GetSecretAQ(Guid.NewGuid())));

        Assert.Equal(foreign.Code, missing.Code);
        Assert.Equal(foreign.Message, missing.Message);
    }

    [Fact]
    public async Task TC04_Administrator_ReadsForeignSecretContent_NotFound()
    {
        var aliceSecret = await _host.StoreAsAsync(_host.Alice, "alice-db", "p@ssw0rd");

        await Assert.ThrowsAsync<SecretNotFoundException>(
            () => _host.As(_host.Admin).Get.ExecuteAsync(new GetSecretAQ(aliceSecret)));
    }

    [Fact]
    public async Task TC05_Administrator_ListsMetadataOfAllSecrets_WithoutContent()
    {
        await _host.StoreAsAsync(_host.Alice, "alice-db", "a");
        await _host.StoreAsAsync(_host.Bob, "bob-api-key", "b");

        var all = await _host.As(_host.Admin).ListAll.ExecuteAsync(new ListAllSecretsMetadataAQ());

        Assert.Equal(2, all.Count);
        Assert.Contains(all, m => m.OwnerId == _host.Alice.Id.Value);
        Assert.Contains(all, m => m.OwnerId == _host.Bob.Id.Value);
        Assert.Null(typeof(SecretMetadataDTO).GetProperty("Value"));
    }

    [Fact]
    public async Task TC06_User_CallsAdministratorOperationDirectly_Denied()
    {
        await _host.StoreAsAsync(_host.Bob, "bob-api-key", "b");

        var ex = await Assert.ThrowsAsync<AccessDeniedException>(
            () => _host.As(_host.Alice).ListAll.ExecuteAsync(new ListAllSecretsMetadataAQ()));

        Assert.Equal(VaultExceptionRegistry.AccessDenied, ex.Code);
        Assert.Equal(VaultExceptionRegistry.AccessDenied, _host.Audit.Last.ReasonCode);
    }

    [Fact]
    public async Task TC07_User_RevokesForeignSecret_NotFound_StatusUnchanged()
    {
        var aliceSecret = await _host.StoreAsAsync(_host.Alice, "alice-db", "p@ssw0rd");

        await Assert.ThrowsAsync<SecretNotFoundException>(
            () => _host.As(_host.Bob).Revoke.ExecuteAsync(new RevokeSecretAC(aliceSecret)));

        Assert.Equal(SecretStatus.Active, _host.Secrets.Find(aliceSecret)!.Status);
    }

    [Fact]
    public async Task TC08_Owner_ReadsRevokedSecret_Denied()
    {
        var id = await _host.StoreAsAsync(_host.Alice, "alice-db", "p@ssw0rd");
        await _host.Revoke.ExecuteAsync(new RevokeSecretAC(id));

        var ex = await Assert.ThrowsAsync<SecretStateException>(() => _host.Get.ExecuteAsync(new GetSecretAQ(id)));

        Assert.Equal(VaultExceptionRegistry.SecretRevoked, ex.Code);
    }

    [Fact]
    public async Task TC09_ExpiredByTime_ButStatusStillActive_IsNotReadable()
    {
        var id = await _host.StoreAsAsync(_host.Alice, "alice-db", "p@ssw0rd", Now.AddHours(1));
        _host.Clock.Advance(TimeSpan.FromHours(2)); // фонова задача ще НЕ виконувалась

        var ex = await Assert.ThrowsAsync<SecretStateException>(() => _host.Get.ExecuteAsync(new GetSecretAQ(id)));

        Assert.Equal(VaultExceptionRegistry.SecretExpired, ex.Code);
        Assert.Equal(SecretStatus.Active, _host.Secrets.Find(id)!.Status);
    }

    [Fact]
    public async Task TC10_Owner_UpdatesExpiredSecret_ReactivatedAndReadable()
    {
        var id = await _host.StoreAsAsync(_host.Alice, "alice-db", "old", Now.AddHours(1));
        _host.Clock.Advance(TimeSpan.FromHours(2));
        Assert.Equal(1, await _host.ExpireJob.ExecuteAsync(new MarkSecretsAsExpiredAC()));
        Assert.Equal(SecretStatus.Expired, _host.Secrets.Find(id)!.Status);

        await _host.As(_host.Alice).UpdatePayload.ExecuteAsync(
            new UpdateSecretPayloadAC(id, Bytes("new"), _host.Clock.UtcNow.AddDays(1)));

        using var content = await _host.Get.ExecuteAsync(new GetSecretAQ(id));
        Assert.Equal("new", Text(content.Value));
        Assert.Equal(SecretStatus.Active, _host.Secrets.Find(id)!.Status);
    }

    [Fact]
    public async Task TC11_Owner_UpdatesRevokedSecret_Denied()
    {
        var id = await _host.StoreAsAsync(_host.Alice, "alice-db", "old");
        await _host.Revoke.ExecuteAsync(new RevokeSecretAC(id));

        var ex = await Assert.ThrowsAsync<SecretStateException>(
            () => _host.UpdatePayload.ExecuteAsync(new UpdateSecretPayloadAC(id, Bytes("new"), null)));

        Assert.Equal(VaultExceptionRegistry.SecretRevoked, ex.Code);
    }

    [Fact]
    public async Task TC13_OwnerCannotBeSetByClient_OwnerIsCurrentUser()
    {
        Assert.Null(typeof(StoreSecretAC).GetProperty("OwnerId"));

        var id = await _host.StoreAsAsync(_host.Alice, "alice-db", "p@ssw0rd");

        Assert.Equal(_host.Alice.Id, _host.Secrets.Find(id)!.OwnerId);
    }

    [Fact]
    public async Task TC16_LockedUserWithValidToken_DeniedEverywhere()
    {
        _host.As(_host.Mallory);

        await Assert.ThrowsAsync<AccountLockedException>(
            () => _host.ListOwn.ExecuteAsync(new ListSecretsMetadataAQ()));
        await Assert.ThrowsAsync<AccountLockedException>(
            () => _host.Store.ExecuteAsync(new StoreSecretAC("mallory-x", Bytes("x"), null)));

        Assert.Equal(_host.Mallory.Id.Value.ToString(), _host.Audit.Last.Actor);
        Assert.Equal(AuditResult.Denied, _host.Audit.Last.Result);
    }

    [Fact]
    public async Task TC17_QuotaExceeded_Denied()
    {
        var host = new VaultTestHost(quota: 3);
        for (int i = 0; i < 3; i++)
        {
            await host.StoreAsAsync(host.Alice, $"secret-{i}", "v");
        }

        await Assert.ThrowsAsync<SecretQuotaExceededException>(() => host.StoreAsAsync(host.Alice, "secret-3", "v"));
    }

    [Fact]
    public async Task TC18_NoToken_Unauthenticated_AuditedAsAnonymous()
    {
        var id = await _host.StoreAsAsync(_host.Alice, "alice-db", "p@ssw0rd");

        var ex = await Assert.ThrowsAsync<UnauthenticatedException>(
            () => _host.As(null).Get.ExecuteAsync(new GetSecretAQ(id)));

        Assert.Equal(VaultExceptionRegistry.Unauthenticated, ex.Code);
        Assert.Equal("ANONYMOUS", _host.Audit.Last.Actor);
    }

    // ---- додаткові сценарії ----

    [Fact]
    public async Task Administrator_ReadsOwnSecret_Allowed_RolesAreCumulative()
    {
        var id = await _host.StoreAsAsync(_host.Admin, "admin-own", "mine");

        using var content = await _host.Get.ExecuteAsync(new GetSecretAQ(id));

        Assert.Equal("mine", Text(content.Value));
    }

    [Fact]
    public async Task User_SeesOnlyOwnMetadata()
    {
        await _host.StoreAsAsync(_host.Alice, "alice-db", "a");
        await _host.StoreAsAsync(_host.Bob, "bob-api-key", "b");

        var own = await _host.As(_host.Alice).ListOwn.ExecuteAsync(new ListSecretsMetadataAQ());

        Assert.Single(own);
        Assert.Equal(_host.Alice.Id.Value, own[0].OwnerId);
    }

    [Fact]
    public async Task User_CannotRenameUpdateOrDeleteForeignSecret()
    {
        var aliceSecret = await _host.StoreAsAsync(_host.Alice, "alice-db", "a");
        _host.As(_host.Bob);

        await Assert.ThrowsAsync<SecretNotFoundException>(
            () => _host.Rename.ExecuteAsync(new RenameSecretAC(aliceSecret, "stolen")));
        await Assert.ThrowsAsync<SecretNotFoundException>(
            () => _host.UpdatePayload.ExecuteAsync(new UpdateSecretPayloadAC(aliceSecret, Bytes("x"), null)));
        await Assert.ThrowsAsync<SecretNotFoundException>(
            () => _host.UpdateExpiration.ExecuteAsync(new UpdateSecretExpirationAC(aliceSecret, null)));
        await Assert.ThrowsAsync<SecretNotFoundException>(
            () => _host.Delete.ExecuteAsync(new DeleteSecretAC(aliceSecret)));

        Assert.NotNull(_host.Secrets.Find(aliceSecret));
    }

    [Fact]
    public async Task Owner_DeletesOwnSecret_AuditIsKept()
    {
        var id = await _host.StoreAsAsync(_host.Alice, "alice-db", "a");

        await _host.Delete.ExecuteAsync(new DeleteSecretAC(id));

        Assert.Null(_host.Secrets.Find(id));
        Assert.Contains(_host.Audit.Records, r => r.SecretId?.Value == id && r.Action == AuditAction.Stored);
    }

    [Fact]
    public async Task ExpirationJob_RunsAsSystem_TouchesOnlyExpiredSecrets()
    {
        var soon = await _host.StoreAsAsync(_host.Alice, "short-lived", "a", Now.AddHours(1));
        var later = await _host.StoreAsAsync(_host.Alice, "long-lived", "b", Now.AddDays(30));
        _host.Clock.Advance(TimeSpan.FromHours(2));

        int marked = await _host.ExpireJob.ExecuteAsync(new MarkSecretsAsExpiredAC());

        Assert.Equal(1, marked);
        Assert.Equal(SecretStatus.Expired, _host.Secrets.Find(soon)!.Status);
        Assert.Equal(SecretStatus.Active, _host.Secrets.Find(later)!.Status);
        Assert.Equal("SYSTEM", _host.Audit.Last.Actor);
    }
}
