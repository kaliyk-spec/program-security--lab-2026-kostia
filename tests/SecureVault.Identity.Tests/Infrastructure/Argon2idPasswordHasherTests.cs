using FluentAssertions;
using SecureVault.Identity.Infrastructure.Cryptography;
using Xunit;

namespace SecureVault.Identity.Tests.Infrastructure;

public sealed class Argon2idPasswordHasherTests
{
    private readonly Argon2idPasswordHasher _hasher = new();

    [Fact]
    public void Verify_ReturnsTrue_ForCorrectPassword()
    {
        var hash = _hasher.Hash("Str0ng-Vault-Pass!");
        _hasher.Verify("Str0ng-Vault-Pass!", hash).Should().BeTrue();
    }

    [Fact]
    public void Verify_ReturnsFalse_ForWrongPassword()
    {
        var hash = _hasher.Hash("Str0ng-Vault-Pass!");
        _hasher.Verify("wrong-password", hash).Should().BeFalse();
    }

    [Fact]
    public void Hash_IsSalted_ProducesDifferentOutputs()
    {
        _hasher.Hash("same-password").Should().NotBe(_hasher.Hash("same-password"));
    }
}
