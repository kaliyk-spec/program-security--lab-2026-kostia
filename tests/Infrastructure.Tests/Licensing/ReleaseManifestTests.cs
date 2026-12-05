using System.Security.Cryptography;
using System.Text;
using SecureVault.Infrastructure.Exception;
using SecureVault.Infrastructure.Exception.Registry;
using SecureVault.Infrastructure.Licensing;

namespace SecureVault.Infrastructure.Tests.Licensing;

/// <summary>I-8: an update is installed only if the manifest signature, version and package SHA-256 are all valid.</summary>
public class ReleaseManifestTests
{
    private const string Product = "SecureVault.Cli";
    private const string FileName = "svault-win-x64.zip";

    private static readonly RSA ReleaseKey = RSA.Create(3072);
    private static readonly Version Installed = new(1, 2, 0);
    private static readonly byte[] Package = RandomNumberGenerator.GetBytes(4096);

    private static SignedReleaseManifestVerifier Verifier() =>
        new(new RsaPssSignatureVerifier(ReleaseKey.ExportSubjectPublicKeyInfoPem()), Product);

    private static byte[] Manifest(byte[] package, string version = "1.3.0", string product = Product) =>
        Encoding.UTF8.GetBytes(
            $$"""{"product":"{{product}}","version":"{{version}}","files":[{"name":"{{FileName}}","sha256":"{{Convert.ToHexString(SHA256.HashData(package)).ToLowerInvariant()}}"}]}""");

    private static byte[] Sign(byte[] data, RSA? key = null) =>
        (key ?? ReleaseKey).SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

    [Fact]
    public void GenuineUpdate_IsAccepted()
    {
        byte[] manifest = Manifest(Package);

        Version version = Verifier().VerifyPackage(manifest, Sign(manifest), Installed, FileName, Package);

        Assert.Equal(new Version(1, 3, 0), version);
    }

    [Fact]
    public void PackageReplaced_IsRejected()
    {
        byte[] manifest = Manifest(Package);
        byte[] malicious = (byte[])Package.Clone();
        malicious[0] ^= 0x01;

        var ex = Assert.Throws<IntegrityViolationException>(() =>
            Verifier().VerifyPackage(manifest, Sign(manifest), Installed, FileName, malicious));

        Assert.Equal(IntegritySubject.ReleaseArtifact, ex.Subject);
    }

    [Fact]
    public void PackageAndHashReplacedTogether_IsRejected()
    {
        byte[] genuine = Manifest(Package);
        byte[] malicious = RandomNumberGenerator.GetBytes(4096);
        byte[] forgedManifest = Manifest(malicious); // attacker controls the mirror: new file + new SHA-256

        Assert.Throws<IntegrityViolationException>(() =>
            Verifier().VerifyPackage(forgedManifest, Sign(genuine), Installed, FileName, malicious));
    }

    [Fact]
    public void ManifestSignedByOtherKey_IsRejected()
    {
        using var attacker = RSA.Create(3072);
        byte[] manifest = Manifest(Package);

        Assert.Throws<IntegrityViolationException>(() =>
            Verifier().VerifyPackage(manifest, Sign(manifest, attacker), Installed, FileName, Package));
    }

    [Fact]
    public void OldSignedRelease_IsRejectedAsDowngrade()
    {
        byte[] manifest = Manifest(Package, version: "1.1.0");

        var ex = Assert.Throws<ReleaseManifestException>(() =>
            Verifier().VerifyPackage(manifest, Sign(manifest), Installed, FileName, Package));

        Assert.Equal(InfrastructureExceptionRegistry.ReleaseDowngrade, ex.Code);
    }

    [Fact]
    public void FileNotListed_IsRejected()
    {
        byte[] manifest = Manifest(Package);

        Assert.Throws<IntegrityViolationException>(() =>
            Verifier().VerifyPackage(manifest, Sign(manifest), Installed, "svault-linux-x64.tar.gz", Package));
    }
}
