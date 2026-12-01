using SecureVault.Infrastructure.Cryptography;
using SecureVault.Infrastructure.Exception;
using SecureVault.Infrastructure.Exception.Registry;

namespace SecureVault.Infrastructure.Tests.Cryptography;

/// <summary>I-7: the application refuses to start with a missing, malformed or substituted master key (T-05).</summary>
public class KeyCheckValueTests
{
    [Fact]
    public void Store_Loads_WhenKeyMatchesKcv()
    {
        var variables = TestKeys.RandomVariables(1);
        var store = TestKeys.Store(variables, 1, 1);

        Assert.Equal(1, store.ActiveKeyVersion);
        Assert.Equal(32, store.GetMasterKey(1).Length);
    }

    [Fact]
    public void Store_Fails_WhenKeyStoreReturnsSubstitutedKey()
    {
        var genuine = TestKeys.RandomVariables(1);
        var kcv = TestKeys.KcvFor(genuine, 1);
        var attackerKeys = TestKeys.RandomVariables(1); // config redirected to a key known to the attacker

        var ex = Assert.Throws<MasterKeyException>(
            () => new EnvironmentMasterKeyStore(1, kcv, name => attackerKeys.GetValueOrDefault(name)));

        Assert.Equal(InfrastructureExceptionRegistry.MasterKeyCheckMismatch, ex.Code);
        Assert.Equal("SVS.INF.3", ex.FullCode);
    }

    [Fact]
    public void Store_Fails_WhenKeyMissing()
    {
        var kcv = TestKeys.KcvFor(TestKeys.RandomVariables(1), 1);

        var ex = Assert.Throws<MasterKeyException>(() => new EnvironmentMasterKeyStore(1, kcv, _ => null));

        Assert.Equal(InfrastructureExceptionRegistry.MasterKeyNotFound, ex.Code);
    }

    [Fact]
    public void Store_Fails_WhenKeyHasWrongLength()
    {
        var kcv = new Dictionary<int, string> { [1] = Convert.ToBase64String(new byte[16]) };
        string shortKey = Convert.ToBase64String(new byte[16]);

        var ex = Assert.Throws<MasterKeyException>(() => new EnvironmentMasterKeyStore(1, kcv, _ => shortKey));

        Assert.Equal(InfrastructureExceptionRegistry.MasterKeyInvalid, ex.Code);
    }

    [Fact]
    public void Store_Fails_WhenActiveVersionNotAllowed()
    {
        var variables = TestKeys.RandomVariables(1);

        Assert.Throws<MasterKeyException>(
            () => new EnvironmentMasterKeyStore(2, TestKeys.KcvFor(variables, 1), name => variables.GetValueOrDefault(name)));
    }
}
