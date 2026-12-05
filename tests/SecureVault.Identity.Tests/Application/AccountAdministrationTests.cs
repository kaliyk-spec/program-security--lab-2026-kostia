using FluentAssertions;
using SecureVault.Identity.Application.Command;
using SecureVault.Identity.Application.Contract;
using SecureVault.Identity.Application.UseCase;
using SecureVault.Identity.Domain.Entity;
using SecureVault.Identity.Domain.Enum;
using SecureVault.Identity.Domain.Exception;
using SecureVault.Identity.Domain.OutsourceContract;
using SecureVault.Identity.Domain.ValueObject;
using SecureVault.Identity.Infrastructure.Persistence;
using Xunit;

namespace SecureVault.Identity.Tests.Application;

/// <summary>
/// ЛР №5: правила доступу до адміністративних операцій Identity (access_control.md, O11, O14, O15;
/// сценарії TC-12, TC-14, TC-15). Сценарії викликаються напряму, без контролера, — перевірка ролі
/// спрацьовує й тоді, коли атрибут <c>[Authorize]</c> обійдено.
/// </summary>
public sealed class AccountAdministrationTests
{
    private readonly IUserRepository _repo = new InMemoryUserRepository();
    private readonly SpyTokens _tokens = new();
    private readonly LockAccountUC _lock;
    private readonly UnlockAccountUC _unlock;

    private readonly UserAccount _admin;
    private readonly UserAccount _admin2;
    private readonly UserAccount _user;
    private readonly UserAccount _other;

    public AccountAdministrationTests()
    {
        _admin = Add("admin", UserRole.Administrator);
        _admin2 = Add("admin2", UserRole.Administrator);
        _user = Add("alice", UserRole.User);
        _other = Add("bob", UserRole.User);

        _lock = new LockAccountUC(_repo, _tokens, new NullAudit());
        _unlock = new UnlockAccountUC(_repo, new NullAudit());
    }

    [Fact]
    public void TC12_Registration_AlwaysGivesUserRole_RoleCannotBePassed()
    {
        var account = UserAccount.Register(UsernameVO.Create("newbie"), PasswordHashVO.FromHash("hash"));

        account.Role.Should().Be(UserRole.User);
        typeof(RegisterUserAC).GetProperty("Role").Should().BeNull();
    }

    [Fact]
    public async Task Administrator_LocksUser_Allowed_AndTokensRevoked()
    {
        await _lock.ExecuteAsync(new LockAccountAC(_user.Id.Value, _admin.Id.Value));

        _user.IsLocked.Should().BeTrue();
        _tokens.RevokedFor.Should().Contain(_user.Id.Value);
    }

    [Fact]
    public async Task TC14_Administrator_LocksAnotherAdministrator_Allowed()
    {
        await _lock.ExecuteAsync(new LockAccountAC(_admin2.Id.Value, _admin.Id.Value));

        _admin2.IsLocked.Should().BeTrue();
    }

    [Fact]
    public async Task TC15_Administrator_LocksSelf_Denied()
    {
        var act = () => _lock.ExecuteAsync(new LockAccountAC(_admin.Id.Value, _admin.Id.Value));

        await act.Should().ThrowAsync<CannotLockSelfException>();
        _admin.IsLocked.Should().BeFalse();
    }

    [Fact]
    public async Task User_CallsLockDirectly_BypassingController_Denied()
    {
        var act = () => _lock.ExecuteAsync(new LockAccountAC(_other.Id.Value, _user.Id.Value));

        await act.Should().ThrowAsync<AdministratorRequiredException>();
        _other.IsLocked.Should().BeFalse();
    }

    [Fact]
    public async Task User_ProbingNonExistentAccount_GetsRoleDenial_NotNotFound()
    {
        var act = () => _lock.ExecuteAsync(new LockAccountAC(Guid.NewGuid(), _user.Id.Value));

        await act.Should().ThrowAsync<AdministratorRequiredException>();
    }

    [Fact]
    public async Task LockedAdministrator_CannotLockOthers()
    {
        await _lock.ExecuteAsync(new LockAccountAC(_admin2.Id.Value, _admin.Id.Value));

        var act = () => _lock.ExecuteAsync(new LockAccountAC(_user.Id.Value, _admin2.Id.Value));

        await act.Should().ThrowAsync<AccountLockedException>();
    }

    [Fact]
    public async Task Administrator_UnlocksUser_Allowed()
    {
        await _lock.ExecuteAsync(new LockAccountAC(_user.Id.Value, _admin.Id.Value));

        await _unlock.ExecuteAsync(new UnlockAccountAC(_user.Id.Value, _admin.Id.Value));

        _user.IsLocked.Should().BeFalse();
    }

    [Fact]
    public async Task User_CannotUnlock()
    {
        await _lock.ExecuteAsync(new LockAccountAC(_other.Id.Value, _admin.Id.Value));

        var act = () => _unlock.ExecuteAsync(new UnlockAccountAC(_other.Id.Value, _user.Id.Value));

        await act.Should().ThrowAsync<AdministratorRequiredException>();
        _other.IsLocked.Should().BeTrue();
    }

    private UserAccount Add(string username, UserRole role)
    {
        var account = UserAccount.Restore(UserIdVO.New(), UsernameVO.Create(username), PasswordHashVO.FromHash("hash"),
            role, AccountStatus.Active, false, null, DateTime.UtcNow);
        _repo.AddAsync(account).GetAwaiter().GetResult();
        return account;
    }

    // --- тестові дублери ---

    private sealed class SpyTokens : ITokenService
    {
        public List<Guid> RevokedFor { get; } = new();
        public TokenPair Issue(UserAccount account) => new("a", DateTime.UtcNow, "r", DateTime.UtcNow);
        public UserIdVO? ValidateRefreshToken(string refreshToken) => null;
        public void Revoke(string refreshToken) { }
        public void RevokeAllForUser(UserIdVO userId) => RevokedFor.Add(userId.Value);
    }

    private sealed class NullAudit : IAuthAuditLogger
    {
        public void LoginSucceeded(Guid userId) { }
        public void LoginFailed(string username) { }
        public void UserRegistered(Guid userId) { }
        public void AccountLocked(Guid userId, Guid byAdministrator) { }
        public void AccountUnlocked(Guid userId, Guid byAdministrator) { }
        public void LoggedOut(Guid userId) { }
    }
}
