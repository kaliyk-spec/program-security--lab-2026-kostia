using FluentAssertions;
using SecureVault.Identity.Application.Security;
using Xunit;

namespace SecureVault.Identity.Tests.Application;

public sealed class PasswordPolicyTests
{
    [Fact]
    public void Rejects_TooShort()
    {
        PasswordPolicy.IsAcceptable("short", out _).Should().BeFalse();
    }

    [Fact]
    public void Rejects_Common()
    {
        PasswordPolicy.IsAcceptable("password", out _).Should().BeFalse();
    }

    [Fact]
    public void Accepts_StrongPassword()
    {
        PasswordPolicy.IsAcceptable("Str0ng-Vault-Pass!", out _).Should().BeTrue();
    }
}
