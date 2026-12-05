using SecureVault.Identity.Domain.Enum;
using SecureVault.Identity.Domain.ValueObject;
using SecureVault.Vault.Domain.Entity;
using SecureVault.Vault.Domain.Enum;
using SecureVault.Vault.Domain.Exception;
using SecureVault.Vault.Domain.Exception.Registry;
using SecureVault.Vault.Domain.Policy;
using SecureVault.Vault.Domain.Security;
using SecureVault.Vault.Domain.ValueObject;
using Xunit;

namespace SecureVault.Vault.Tests.Domain;

/// <summary>Unit-тести трьох шарів моделі доступу: роль, власник, атрибути.</summary>
public sealed class AccessControlDPoliciesTests
{
    private static readonly DateTime Now = new(2026, 11, 6, 12, 0, 0, DateTimeKind.Utc);

    private static EncryptedDataVO Payload()
        => new(new byte[] { 1, 2, 3 }, new byte[12], new byte[16], new byte[32], new byte[12], new byte[16], 1);

    private static SecretItem NewSecret(UserIdVO owner, DateTime? expiresAtUtc = null)
        => SecretItem.Create(SecretIdVO.New(), owner, SecretNameVO.Create("test-secret"), Payload(), Now, expiresAtUtc);

    // ---- шар 1: роль ----

    [Fact]
    public void Roles_AreCumulative_AdministratorIsAlsoUser()
    {
        var admin = ActorVO.ForUser(UserIdVO.New(), UserRole.Administrator);
        var user = ActorVO.ForUser(UserIdVO.New(), UserRole.User);

        Assert.True(admin.IsInRole(UserRole.User));
        Assert.True(admin.IsInRole(UserRole.Administrator));
        Assert.True(user.IsInRole(UserRole.User));
        Assert.False(user.IsInRole(UserRole.Administrator));
        Assert.False(ActorVO.SystemActor.IsInRole(UserRole.User));
    }

    [Fact]
    public void RoleDPolicy_UserRequestingAdministrator_Denied()
    {
        var user = ActorVO.ForUser(UserIdVO.New(), UserRole.User);

        Assert.Throws<AccessDeniedException>(() => RoleDPolicy.EnsureRole(user, UserRole.Administrator));
    }

    [Fact]
    public void RoleDPolicy_OnlySystemPassesEnsureSystem()
    {
        var admin = ActorVO.ForUser(UserIdVO.New(), UserRole.Administrator);

        Assert.Throws<AccessDeniedException>(() => RoleDPolicy.EnsureSystem(admin));
        RoleDPolicy.EnsureSystem(ActorVO.SystemActor);
    }

    // ---- шар 2: власник ----

    [Fact]
    public void Ownership_Owner_Allowed()
    {
        var owner = UserIdVO.New();

        SecretOwnershipDPolicy.Ensure(NewSecret(owner), owner);
    }

    [Fact]
    public void Ownership_ForeignAndMissing_ThrowSameException()
    {
        var foreign = Assert.Throws<SecretNotFoundException>(
            () => SecretOwnershipDPolicy.Ensure(NewSecret(UserIdVO.New()), UserIdVO.New()));
        var missing = Assert.Throws<SecretNotFoundException>(
            () => SecretOwnershipDPolicy.Ensure(null, UserIdVO.New()));

        Assert.Equal(foreign.Code, missing.Code);
    }

    // ---- шар 3: атрибути ----

    [Fact]
    public void Access_ActiveButExpiredByTime_Denied()
    {
        var secret = NewSecret(UserIdVO.New(), Now.AddMinutes(5));

        var ex = Assert.Throws<SecretStateException>(() => AccessSecretDPolicy.Ensure(secret, Now.AddMinutes(10)));

        Assert.Equal(VaultExceptionRegistry.SecretExpired, ex.Code);
    }

    [Fact]
    public void Revoked_IsTerminal()
    {
        var secret = NewSecret(UserIdVO.New());
        secret.Revoke();

        Assert.Throws<SecretStateException>(() => secret.Revoke());
        Assert.Throws<SecretStateException>(() => secret.ChangeExpiration(Now.AddDays(1), Now));
        Assert.Throws<SecretStateException>(() => secret.ReplacePayload(Payload(), Now.AddDays(1), Now));
        Assert.Equal(SecretStatus.Revoked, secret.Status);
    }

    [Fact]
    public void Create_WithPastExpiration_Denied()
    {
        Assert.Throws<SecretStateException>(() => NewSecret(UserIdVO.New(), Now.AddMinutes(-1)));
    }

    [Fact]
    public void MarkExpired_BeforeExpiration_Denied()
    {
        var secret = NewSecret(UserIdVO.New(), Now.AddDays(1));

        Assert.Throws<SecretStateException>(() => secret.MarkExpired(Now));
    }

    [Fact]
    public void Quota_Reached_Denied()
    {
        SecretQuotaDPolicy.Ensure(2, 3);
        Assert.Throws<SecretQuotaExceededException>(() => SecretQuotaDPolicy.Ensure(3, 3));
    }
}
