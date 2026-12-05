using SecureVault.Infrastructure.Exception;
using SecureVault.Infrastructure.Exception.Registry;
using SecureVault.Infrastructure.Licensing;
using static SecureVault.Infrastructure.Tests.Licensing.LicenseTestData;

namespace SecureVault.Infrastructure.Tests.Licensing;

/// <summary>Terms enforced at runtime: expiry → Community, seat limit, feature list, license files on startup.</summary>
public class LicenseEnforcementTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("svs-license-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Fact]
    public void ExpiredSubscription_FallsBackToCommunity()
    {
        LicenseGrant pro = Verifier().Verify(License(), Sign(License()), null, Now);
        var provider = new LicenseProvider(pro, new FixedTimeProvider(new DateTime(2027, 12, 1, 0, 0, 0, DateTimeKind.Utc)));

        Assert.Equal(LicenseEdition.Pro, provider.Installed.Edition);
        Assert.Equal(LicenseEdition.Community, provider.Current.Edition);
        Assert.Equal(LicenseGrant.CommunityMaxUsers, provider.Current.MaxUsers);
        Assert.False(provider.Current.HasFeature(LicenseFeatures.AuditExport));
    }

    [Theory]
    [InlineData(4, true)]
    [InlineData(5, false)]
    public async Task Community_AllowsFiveAccounts(int existing, bool allowed)
    {
        var guard = new LicenseGuard(new LicenseProvider(LicenseGrant.Community, TimeProvider.System), new FixedSeats(existing));

        if (allowed)
        {
            await guard.EnsureUserSeatAvailableAsync();
        }
        else
        {
            var ex = await Assert.ThrowsAsync<LicenseException>(() => guard.EnsureUserSeatAvailableAsync());
            Assert.Equal(InfrastructureExceptionRegistry.LicenseUserLimitReached, ex.Code);
            Assert.Equal("SVS.INF.26", ex.FullCode);
        }
    }

    [Fact]
    public async Task Pro_AllowsSeatsFromLicense()
    {
        LicenseGrant pro = Verifier().Verify(License(maxUsers: 50), Sign(License(maxUsers: 50)), null, Now);
        var guard = new LicenseGuard(new LicenseProvider(pro, new FixedTimeProvider(Now)), new FixedSeats(49));

        await guard.EnsureUserSeatAvailableAsync();
    }

    [Fact]
    public void Feature_NotInLicense_IsDenied()
    {
        var guard = new LicenseGuard(new LicenseProvider(LicenseGrant.Community, TimeProvider.System), new FixedSeats(0));

        var ex = Assert.Throws<LicenseException>(() => guard.RequireFeature(LicenseFeatures.AuditExport));

        Assert.Equal(InfrastructureExceptionRegistry.LicenseFeatureNotAvailable, ex.Code);
    }

    [Fact]
    public void Load_NoLicenseConfigured_IsCommunity()
    {
        LicenseProvider provider = LicenseProvider.Load("", null, null, Verifier(), new FixedTimeProvider(Now));

        Assert.Equal(LicenseEdition.Community, provider.Current.Edition);
    }

    [Fact]
    public void Load_ValidFiles_IsPro()
    {
        string path = WriteLicense(License(), Sign(License()));

        LicenseProvider provider = LicenseProvider.Load(path, null, null, Verifier(), new FixedTimeProvider(Now));

        Assert.Equal(LicenseEdition.Pro, provider.Current.Edition);
    }

    [Fact]
    public void Load_LicenseEditedOnDisk_StopsStartup()
    {
        byte[] license = License();
        string path = WriteLicense(Replace(license, "2027-12-01", "2099-12-01"), Sign(license));

        var ex = Assert.Throws<IntegrityViolationException>(() =>
            LicenseProvider.Load(path, null, null, Verifier(), new FixedTimeProvider(Now)));

        Assert.Equal(IntegritySubject.License, ex.Subject);
    }

    [Fact]
    public void Load_SignatureDeleted_StopsStartup()
    {
        string path = WriteLicense(License(), Sign(License()));
        File.Delete(Path.ChangeExtension(path, ".sig"));

        var ex = Assert.Throws<LicenseException>(() =>
            LicenseProvider.Load(path, null, null, Verifier(), new FixedTimeProvider(Now)));

        Assert.Equal(InfrastructureExceptionRegistry.LicenseFileMissing, ex.Code);
    }

    private string WriteLicense(byte[] license, byte[] signature)
    {
        string path = Path.Combine(_dir, "license.json");
        File.WriteAllBytes(path, license);
        File.WriteAllBytes(Path.Combine(_dir, "license.sig"), signature);
        return path;
    }

    private sealed class FixedSeats(int count) : IUserSeatCounter
    {
        public Task<int> CountAsync(CancellationToken ct = default) => Task.FromResult(count);
    }
}
