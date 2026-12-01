using FluentAssertions;
using SecureVault.Identity.Domain.Exception;
using SecureVault.Identity.Domain.ValueObject;
using Xunit;

namespace SecureVault.Identity.Tests.Domain;

public sealed class UsernameVOTests
{
    [Fact]
    public void Create_NormalizesToLowerCase()
    {
        UsernameVO.Create("Kaliy_6").Value.Should().Be("kaliy_6");
    }

    [Fact]
    public void Create_EqualIgnoringCase()
    {
        UsernameVO.Create("Admin").Should().Be(UsernameVO.Create("admin"));
    }

    [Theory]
    [InlineData("ab")]              // надто короткий
    [InlineData("has space")]       // пробіл
    [InlineData("інвалід")]         // недозволені символи
    [InlineData("name!")]           // спецсимвол
    public void Create_RejectsInvalid(string raw)
    {
        var act = () => UsernameVO.Create(raw);
        act.Should().Throw<InvalidUsernameException>();
    }
}
