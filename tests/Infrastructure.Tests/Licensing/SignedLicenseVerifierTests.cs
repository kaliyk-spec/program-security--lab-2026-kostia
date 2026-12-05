using SecureVault.Infrastructure.Exception;
using SecureVault.Infrastructure.Exception.Registry;
using SecureVault.Infrastructure.Licensing;
using static SecureVault.Infrastructure.Tests.Licensing.LicenseTestData;

namespace SecureVault.Infrastructure.Tests.Licensing;

/// <summary>I-11: a correct license is accepted; any change of signed parameters is detected (licensing_strategy.md §6).</summary>
public class SignedLicenseVerifierTests
{
    [Fact]
    public void Valid_License_GrantsPro()
    {
        byte[] license = License(maxUsers: 50, features: new[] { LicenseFeatures.AuditExport });

        LicenseGrant grant = Verifier().Verify(license, Sign(license), null, Now);

        Assert.Equal(LicenseEdition.Pro, grant.Edition);
        Assert.Equal(50, grant.MaxUsers);
        Assert.True(grant.HasFeature(LicenseFeatures.AuditExport));
        Assert.False(grant.HasFeature(LicenseFeatures.KeysRotation));
    }

    [Theory]
    [InlineData("2027-12-01T00:00:00Z", "2099-12-01T00:00:00Z")]   // строк дії
    [InlineData("\"maxUsers\":50", "\"maxUsers\":5000")]           // кількість користувачів
    [InlineData("\"audit.export\"", "\"keys.rotation\"")]          // перелік функцій
    [InlineData("Test Org", "Evil Org")]                           // власник
    public void Modified_SignedParameter_IsRejected(string oldValue, string newValue)
    {
        byte[] license = License();
        byte[] signature = Sign(license);
        byte[] tampered = Replace(license, oldValue, newValue);

        var ex = Assert.Throws<IntegrityViolationException>(() => Verifier().Verify(tampered, signature, null, Now));

        Assert.Equal(IntegritySubject.License, ex.Subject);
        Assert.Equal("SVS.INF.10", ex.FullCode);
    }

    [Fact]
    public void License_SignedWithAttackerKey_IsRejected()
    {
        byte[] forged = License(expiresAt: "2099-12-01T00:00:00Z", maxUsers: 100_000);

        var ex = Assert.Throws<IntegrityViolationException>(() => Verifier().Verify(forged, Sign(forged, Attacker), null, Now));

        Assert.Equal(IntegritySubject.License, ex.Subject);
    }

    [Fact]
    public void TruncatedSignature_IsRejected()
    {
        byte[] license = License();

        Assert.Throws<IntegrityViolationException>(() => Verifier().Verify(license, Sign(license)[..100], null, Now));
    }

    [Fact]
    public void OtherProduct_IsRejected()
    {
        byte[] license = License(productId: "Other.Product");

        var ex = Assert.Throws<LicenseException>(() => Verifier().Verify(license, Sign(license), null, Now));

        Assert.Equal(InfrastructureExceptionRegistry.LicenseProductMismatch, ex.Code);
    }

    [Fact]
    public void BoundLicense_OnOtherInstallation_IsRejected()
    {
        Guid boundTo = Guid.NewGuid();
        byte[] license = License(installationId: boundTo);

        var ex = Assert.Throws<LicenseException>(() => Verifier().Verify(license, Sign(license), Guid.NewGuid(), Now));
        Assert.Equal(InfrastructureExceptionRegistry.LicenseInstallationMismatch, ex.Code);

        Assert.Equal(LicenseEdition.Pro, Verifier().Verify(license, Sign(license), boundTo, Now).Edition);
    }

    [Fact]
    public void IssuedInTheFuture_IsRejected()
    {
        byte[] license = License(issuedAt: "2027-06-01T00:00:00Z", expiresAt: "2028-06-01T00:00:00Z");

        var ex = Assert.Throws<LicenseException>(() => Verifier().Verify(license, Sign(license), null, Now));

        Assert.Equal(InfrastructureExceptionRegistry.LicenseNotYetValid, ex.Code);
    }

    [Theory]
    [InlineData("Community")]
    [InlineData("Ultimate")]
    public void SignedButInvalidEdition_IsMalformed(string edition)
    {
        byte[] license = License(edition: edition);

        var ex = Assert.Throws<LicenseException>(() => Verifier().Verify(license, Sign(license), null, Now));

        Assert.Equal(InfrastructureExceptionRegistry.LicenseMalformed, ex.Code);
    }

    [Fact]
    public void SignedUnknownField_IsMalformed()
    {
        byte[] license = Replace(License(), "\"licensee\"", "\"admin\":true,\"licensee\"");

        var ex = Assert.Throws<LicenseException>(() => Verifier().Verify(license, Sign(license), null, Now));

        Assert.Equal(InfrastructureExceptionRegistry.LicenseMalformed, ex.Code);
    }

    [Fact]
    public void PrivateKeyPem_CannotBeUsedAsTrustedKey()
    {
        string privatePem = LicenseTestData.Developer.ExportPkcs8PrivateKeyPem();

        Assert.Throws<ArgumentException>(() => new RsaPssSignatureVerifier(privatePem));
    }
}
