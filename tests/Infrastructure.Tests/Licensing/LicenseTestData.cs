using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecureVault.Infrastructure.Licensing;

namespace SecureVault.Infrastructure.Tests.Licensing;

/// <summary>Test issuer: RSA-3072 key pairs generated at runtime; private keys never leave the test process.</summary>
internal static class LicenseTestData
{
    public static readonly DateTime Now = new(2026, 12, 3, 12, 0, 0, DateTimeKind.Utc);

    /// <summary>Developer (issuer) key.</summary>
    public static readonly RSA Developer = RSA.Create(3072);

    /// <summary>Key of an attacker who knows the format but not the developer's private key.</summary>
    public static readonly RSA Attacker = RSA.Create(3072);

    public static SignedLicenseVerifier Verifier() =>
        new(new RsaPssSignatureVerifier(Developer.ExportSubjectPublicKeyInfoPem()));

    public static byte[] Sign(byte[] data, RSA? key = null) =>
        (key ?? Developer).SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

    public static byte[] License(
        string productId = SignedLicenseVerifier.ProductId,
        string edition = "Pro",
        string issuedAt = "2026-12-01T00:00:00Z",
        string expiresAt = "2027-12-01T00:00:00Z",
        int maxUsers = 50,
        string[]? features = null,
        Guid? installationId = null) =>
        JsonSerializer.SerializeToUtf8Bytes(new
        {
            licenseId = Guid.Parse("7f3c2a9e-4b1d-4e8a-9c6f-2d5e8b1a0c47"),
            productId,
            licensee = "Test Org",
            edition,
            issuedAt,
            expiresAt,
            maxUsers,
            features = features ?? new[] { LicenseFeatures.AuditExport },
            installationId,
        });

    /// <summary>Edits the license text as a user with a text editor would.</summary>
    public static byte[] Replace(byte[] license, string oldValue, string newValue)
    {
        string text = Encoding.UTF8.GetString(license);
        Assert.Contains(oldValue, text);
        return Encoding.UTF8.GetBytes(text.Replace(oldValue, newValue, StringComparison.Ordinal));
    }
}

/// <summary>Fixed clock for expiry checks.</summary>
internal sealed class FixedTimeProvider(DateTime utcNow) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => new(utcNow, TimeSpan.Zero);
}
