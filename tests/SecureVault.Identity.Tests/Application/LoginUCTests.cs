using FluentAssertions;
using SecureVault.Identity.Application.Command;
using SecureVault.Identity.Application.Contract;
using SecureVault.Identity.Application.UseCase;
using SecureVault.Identity.Domain.Entity;
using SecureVault.Identity.Domain.Exception;
using SecureVault.Identity.Domain.OutsourceContract;
using SecureVault.Identity.Domain.ValueObject;
using SecureVault.Identity.Infrastructure.Cryptography;
using SecureVault.Identity.Infrastructure.Persistence;
using Xunit;

namespace SecureVault.Identity.Tests.Application;

/// <summary>
/// Перевіряє порядок входу та уніфіковану помилку автентифікації (T-18):
/// невірний пароль і неіснуючий користувач дають один і той самий виняток.
/// </summary>
public sealed class LoginUCTests
{
    private const string Username = "kaliy_6";
    private const string Password = "Str0ng-Vault-Pass!";

    private readonly IUserRepository _repo = new InMemoryUserRepository();
    private readonly IPasswordHasher _hasher = new Argon2idPasswordHasher();
    private readonly LoginUC _login;

    public LoginUCTests()
    {
        // зареєструвати користувача через реальний сценарій реєстрації
        var register = new RegisterUserUC(_repo, _hasher, new NullAudit());
        register.ExecuteAsync(new RegisterUserAC(Username, Password)).GetAwaiter().GetResult();

        _login = new LoginUC(_repo, _hasher, new FakeTotp(), new IdentityProtector(), new FakeTokens(), new NullAudit());
    }

    [Fact]
    public async Task Login_Succeeds_WithCorrectCredentials()
    {
        var result = await _login.ExecuteAsync(new LoginAC(Username, Password));
        result.AccessToken.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task Login_Fails_WithWrongPassword()
    {
        var act = async () => await _login.ExecuteAsync(new LoginAC(Username, "wrong-password"));
        await act.Should().ThrowAsync<InvalidCredentialsException>();
    }

    [Fact]
    public async Task Login_Fails_WithUnknownUser_SameException()
    {
        var act = async () => await _login.ExecuteAsync(new LoginAC("nobody", Password));
        await act.Should().ThrowAsync<InvalidCredentialsException>();
    }

    // --- тестові дублери ---

    private sealed class FakeTotp : ITotpVerifier
    {
        public string GenerateSecret() => "SECRET";
        public bool Verify(string secretBase32, string code) => true;
    }

    private sealed class IdentityProtector : ISecretProtector
    {
        public string Protect(string plaintext) => plaintext;
        public string Unprotect(string ciphertext) => ciphertext;
    }

    private sealed class FakeTokens : ITokenService
    {
        public TokenPair Issue(UserAccount account)
            => new("access", DateTime.UtcNow.AddMinutes(15), "refresh", DateTime.UtcNow.AddDays(7));
        public UserIdVO? ValidateRefreshToken(string refreshToken) => null;
        public void Revoke(string refreshToken) { }
        public void RevokeAllForUser(UserIdVO userId) { }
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
