using System.Text;
using SecureVault.Infrastructure.Exception;
using SecureVault.Infrastructure.Licensing;
using Xunit.Abstractions;

namespace SecureVault.Infrastructure.Tests.Licensing;

/// <summary>
/// License issued with OpenSSL 3.x (lab 8, steps 2–6) is verified by the embedded production key
/// <see cref="TrustedKeys.LicensePublicKeyPem"/>:
/// <c>openssl dgst -sha256 -sign private.pem -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest -out license.sig license.json</c>.
/// Files are stored as Base64 so that git line-ending conversion cannot change the signed bytes.
/// </summary>
public class OpenSslLicenseInteropTests(ITestOutputHelper output)
{
    private const string LicenseJsonBase64 =
        "ewogICJsaWNlbnNlSWQiOiAiN2YzYzJhOWUtNGIxZC00ZThhLTljNmYtMmQ1ZThiMWEwYzQ3IiwKICAicHJvZHVjdElkIjogIlNlY3VyZVZhdWx0LlNlcnZpY2UiLAogICJsaWNlbnNlZSI6ICJLQlpJLTIzLTEgS2FsaXkgS29zdGlhIiwKICAiZWRpdGlvbiI6ICJQcm8iLAogICJpc3N1ZWRBdCI6ICIyMDI2LTEyLTAzVDAwOjAwOjAwWiIsCiAgImV4cGlyZXNBdCI6ICIyMDI3LTEyLTAzVDAwOjAwOjAwWiIsCiAgIm1heFVzZXJzIjogNTAsCiAgImZlYXR1cmVzIjogWyJhdWRpdC5leHBvcnQiLCAia2V5cy5yb3RhdGlvbiJdLAogICJpbnN0YWxsYXRpb25JZCI6IG51bGwKfQo=";

    private const string LicenseSigBase64 =
        "b2CEhHrBlNSvIf+jIjSgHj/+GyUlJ2PeyzmVRqnq/WV4suA9xPy4WRp/kpR/g8EugA6NXw87xkjYoqKbWvAb4qB6axgBMioCZfTq/FJmzThm+N1S5NButOQBdsVvcFaeseb75KfDe1JeV8JeQd47q/fohuiqPfDj5wQq6qlixeDxRV3TltwDncMYjb8H50o/QJq9Pg0Q2y5xMS42mzMaRKopb9T97pCl/mVshibLtavpfNyi+scaurssYgS5GvkY3ZLwLLLo6a11wURl00Oy4fXrH2MnBd+Tf0TUmaz34yvN61XQ/RVDNBV0G0Lg1r5Fmmfcmn/PVt3wDuLj92toKPLGW4v8F5O5VNsLBO0rQeNazabTqjgKvy+7c/ngLGhXAnlxm3GLkNV5Vz+d649v2k0kDBR2H7OU3B3hFAzeLjextpM9/eVDbNajeGNYB2iVSm2CeektYEOZiQ+QQk8wBHMTlHsuomLtvpDeA56uUys1lXgx1YsjhxvjPbcGYkh/";

    private static readonly DateTime Now = new(2026, 12, 3, 12, 0, 0, DateTimeKind.Utc);

    private static SignedLicenseVerifier ProductionVerifier() =>
        new(new RsaPssSignatureVerifier(TrustedKeys.LicensePublicKeyPem));

    [Fact]
    public void EmbeddedKey_IsRsa3072()
    {
        using var key = new RsaPssSignatureVerifier(TrustedKeys.LicensePublicKeyPem);

        Assert.Equal(3072, key.KeySizeBits);
    }

    [Fact]
    public void OpenSslSignedLicense_IsAccepted()
    {
        byte[] license = Convert.FromBase64String(LicenseJsonBase64);

        LicenseGrant grant = ProductionVerifier().Verify(license, Convert.FromBase64String(LicenseSigBase64), null, Now);

        output.WriteLine(Encoding.UTF8.GetString(license));
        output.WriteLine($"Result: VALID, edition {grant.Edition}, until {grant.ExpiresAtUtc:u}, users {grant.MaxUsers}");
        Assert.Equal(LicenseEdition.Pro, grant.Edition);
        Assert.Equal("KBZI-23-1 Kaliy Kostia", grant.Licensee);
        Assert.Equal(new DateTime(2027, 12, 3, 0, 0, 0, DateTimeKind.Utc), grant.ExpiresAtUtc);
    }

    [Fact]
    public void OpenSslSignedLicense_WithEditedExpiry_IsRejected()
    {
        string text = Encoding.UTF8.GetString(Convert.FromBase64String(LicenseJsonBase64));
        byte[] tampered = Encoding.UTF8.GetBytes(text.Replace("2027-12-03", "2099-12-03", StringComparison.Ordinal));

        var ex = Assert.Throws<IntegrityViolationException>(() =>
            ProductionVerifier().Verify(tampered, Convert.FromBase64String(LicenseSigBase64), null, Now));

        output.WriteLine($"expiresAt 2027-12-03 -> 2099-12-03, signature unchanged: INVALID ({ex.FullCode}, {ex.Subject})");
        Assert.Equal(IntegritySubject.License, ex.Subject);
    }
}
