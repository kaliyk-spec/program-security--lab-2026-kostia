using System.Text.Json;
using System.Text.Json.Serialization;
using SecureVault.Infrastructure.Exception;
using SecureVault.Infrastructure.Exception.Registry;

namespace SecureVault.Infrastructure.Licensing;

/// <summary>
/// I-11 (integrity_strategy.md): verifies <c>license.json</c> + <c>license.sig</c>.
/// Order: size → RSA-PSS signature over the exact file bytes → JSON → product → installation → issue date.
/// Nothing from the file is trusted before the signature is valid.
/// </summary>
public sealed class SignedLicenseVerifier
{
    /// <summary>Product identifier this build accepts.</summary>
    public const string ProductId = "SecureVault.Service";

    /// <summary>Upper bound for a license file.</summary>
    public const int MaxLicenseBytes = 16 * 1024;

    /// <summary>Tolerated clock difference between issuer and installation.</summary>
    public static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    private readonly RsaPssSignatureVerifier _signature;

    /// <summary>Creates the verifier.</summary>
    /// <param name="signature">Verifier with the trusted license public key.</param>
    public SignedLicenseVerifier(RsaPssSignatureVerifier signature)
    {
        ArgumentNullException.ThrowIfNull(signature);
        _signature = signature;
    }

    /// <summary>Verifies the license and returns the rights it grants.</summary>
    /// <param name="licenseBytes">Exact bytes of <c>license.json</c>.</param>
    /// <param name="signature">Bytes of <c>license.sig</c>.</param>
    /// <param name="installationId">Identifier of this installation, if configured.</param>
    /// <param name="nowUtc">Current UTC time.</param>
    /// <returns>Pro grant; expiry is applied later by <see cref="LicenseGrant.EffectiveAt"/>.</returns>
    /// <exception cref="IntegrityViolationException">Signature is invalid: the file was modified or not issued by the developer.</exception>
    /// <exception cref="LicenseException">Malformed content, another product or installation, issue date in the future.</exception>
    public LicenseGrant Verify(byte[] licenseBytes, byte[] signature, Guid? installationId, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(licenseBytes);
        ArgumentNullException.ThrowIfNull(signature);

        if (licenseBytes.Length == 0 || licenseBytes.Length > MaxLicenseBytes)
        {
            throw new LicenseException(InfrastructureExceptionRegistry.LicenseMalformed);
        }

        if (!_signature.Verify(licenseBytes, signature))
        {
            throw new IntegrityViolationException(IntegritySubject.License);
        }

        LicenseDocument document = Parse(licenseBytes);
        LicenseEdition edition = Validate(document);

        if (!string.Equals(document.ProductId, ProductId, StringComparison.Ordinal))
        {
            throw new LicenseException(InfrastructureExceptionRegistry.LicenseProductMismatch);
        }

        if (document.InstallationId is { } boundTo && boundTo != installationId)
        {
            throw new LicenseException(InfrastructureExceptionRegistry.LicenseInstallationMismatch);
        }

        if (nowUtc + ClockSkew < document.IssuedAt.UtcDateTime)
        {
            throw new LicenseException(InfrastructureExceptionRegistry.LicenseNotYetValid);
        }

        return LicenseGrant.FromVerified(document, edition);
    }

    private static LicenseDocument Parse(byte[] licenseBytes)
    {
        try
        {
            return JsonSerializer.Deserialize<LicenseDocument>(licenseBytes, JsonOptions)
                   ?? throw new LicenseException(InfrastructureExceptionRegistry.LicenseMalformed);
        }
        catch (JsonException)
        {
            throw new LicenseException(InfrastructureExceptionRegistry.LicenseMalformed);
        }
    }

    private static LicenseEdition Validate(LicenseDocument document)
    {
        bool valid = document.LicenseId != Guid.Empty
                     && !string.IsNullOrWhiteSpace(document.ProductId)
                     && !string.IsNullOrWhiteSpace(document.Licensee)
                     && document.Features is not null
                     && document.MaxUsers > 0
                     && document.ExpiresAt > document.IssuedAt
                     && Enum.TryParse(document.Edition, ignoreCase: false, out LicenseEdition edition)
                     && edition != LicenseEdition.Community
                     && Enum.IsDefined(edition);

        if (!valid)
        {
            throw new LicenseException(InfrastructureExceptionRegistry.LicenseMalformed);
        }

        return Enum.Parse<LicenseEdition>(document.Edition!);
    }
}
