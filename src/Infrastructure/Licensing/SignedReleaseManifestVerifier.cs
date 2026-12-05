using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecureVault.Infrastructure.Exception;
using SecureVault.Infrastructure.Exception.Registry;

namespace SecureVault.Infrastructure.Licensing;

/// <summary>One package listed in a release manifest.</summary>
public sealed class ReleaseFileEntry
{
    /// <summary>File name, e.g. <c>svault-win-x64.zip</c>.</summary>
    [JsonPropertyName("name")]
    public string? Name { get; init; }

    /// <summary>Lower-case hex SHA-256 of the file.</summary>
    [JsonPropertyName("sha256")]
    public string? Sha256 { get; init; }
}

/// <summary>Content of <c>release-manifest.json</c>, signed by the release key in CI.</summary>
public sealed class ReleaseManifest
{
    /// <summary>Product, e.g. <c>SecureVault.Cli</c>.</summary>
    [JsonPropertyName("product")]
    public string? Product { get; init; }

    /// <summary>Semantic version of the release.</summary>
    [JsonPropertyName("version")]
    public string? Version { get; init; }

    /// <summary>Packages of the release.</summary>
    [JsonPropertyName("files")]
    public ReleaseFileEntry[]? Files { get; init; }
}

/// <summary>
/// I-8 (integrity_strategy.md): authenticity of an update before installation.
/// The manifest (product, version, SHA-256 of each package) is signed with RSA-PSS by the release key;
/// the package is accepted only if the signature is valid, the version is newer and its SHA-256 matches the manifest.
/// The file name or download URL is never trusted by itself.
/// </summary>
public sealed class SignedReleaseManifestVerifier
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    private readonly RsaPssSignatureVerifier _releaseKey;
    private readonly string _product;

    /// <summary>Creates the verifier.</summary>
    /// <param name="releaseKey">Release public key (separate from the license key).</param>
    /// <param name="product">Expected product.</param>
    public SignedReleaseManifestVerifier(RsaPssSignatureVerifier releaseKey, string product)
    {
        ArgumentNullException.ThrowIfNull(releaseKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(product);
        _releaseKey = releaseKey;
        _product = product;
    }

    /// <summary>Verifies an update package.</summary>
    /// <param name="manifestBytes">Exact bytes of the manifest.</param>
    /// <param name="manifestSignature">Manifest signature.</param>
    /// <param name="installedVersion">Currently installed version.</param>
    /// <param name="fileName">Name of the downloaded package.</param>
    /// <param name="package">Package bytes.</param>
    /// <returns>Verified version of the update.</returns>
    /// <exception cref="IntegrityViolationException">Manifest signature invalid, package not listed or its hash differs.</exception>
    /// <exception cref="ReleaseManifestException">Malformed manifest, another product or not a newer version.</exception>
    public Version VerifyPackage(
        byte[] manifestBytes,
        byte[] manifestSignature,
        Version installedVersion,
        string fileName,
        byte[] package)
    {
        ArgumentNullException.ThrowIfNull(manifestBytes);
        ArgumentNullException.ThrowIfNull(manifestSignature);
        ArgumentNullException.ThrowIfNull(installedVersion);
        ArgumentException.ThrowIfNullOrWhiteSpace(fileName);
        ArgumentNullException.ThrowIfNull(package);

        if (!_releaseKey.Verify(manifestBytes, manifestSignature))
        {
            throw new IntegrityViolationException(IntegritySubject.ReleaseArtifact);
        }

        ReleaseManifest manifest = Parse(manifestBytes);

        if (!string.Equals(manifest.Product, _product, StringComparison.Ordinal))
        {
            throw new ReleaseManifestException(InfrastructureExceptionRegistry.ReleaseProductMismatch);
        }

        if (!Version.TryParse(manifest.Version, out Version? version))
        {
            throw new ReleaseManifestException(InfrastructureExceptionRegistry.ReleaseManifestMalformed);
        }

        if (version <= installedVersion)
        {
            throw new ReleaseManifestException(InfrastructureExceptionRegistry.ReleaseDowngrade);
        }

        ReleaseFileEntry? entry = manifest.Files!.FirstOrDefault(f => string.Equals(f.Name, fileName, StringComparison.Ordinal));
        if (entry is null || !HashMatches(entry.Sha256!, package))
        {
            throw new IntegrityViolationException(IntegritySubject.ReleaseArtifact);
        }

        return version;
    }

    private static bool HashMatches(string expectedHex, byte[] package)
    {
        byte[] expected;
        try
        {
            expected = Convert.FromHexString(expectedHex);
        }
        catch (FormatException)
        {
            return false;
        }

        return expected.Length == SHA256.HashSizeInBytes
               && CryptographicOperations.FixedTimeEquals(SHA256.HashData(package), expected);
    }

    private static ReleaseManifest Parse(byte[] manifestBytes)
    {
        ReleaseManifest? manifest;
        try
        {
            manifest = JsonSerializer.Deserialize<ReleaseManifest>(manifestBytes, JsonOptions);
        }
        catch (JsonException)
        {
            throw new ReleaseManifestException(InfrastructureExceptionRegistry.ReleaseManifestMalformed);
        }

        if (manifest?.Files is null || manifest.Files.Any(f => string.IsNullOrWhiteSpace(f.Name) || string.IsNullOrWhiteSpace(f.Sha256)))
        {
            throw new ReleaseManifestException(InfrastructureExceptionRegistry.ReleaseManifestMalformed);
        }

        return manifest;
    }
}
