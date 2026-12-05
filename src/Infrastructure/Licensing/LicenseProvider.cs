using SecureVault.Infrastructure.Exception;
using SecureVault.Infrastructure.Exception.Registry;

namespace SecureVault.Infrastructure.Licensing;

/// <summary>
/// Holds the license verified at startup and answers which rights are in force now.
/// A configured but missing, modified or foreign license stops the startup (fail securely, SP-4.5);
/// no configured license means Community; an expired subscription means Community.
/// </summary>
public sealed class LicenseProvider
{
    private readonly TimeProvider _time;

    /// <summary>Creates the provider.</summary>
    /// <param name="installed">Verified grant or <see cref="LicenseGrant.Community"/>.</param>
    /// <param name="time">Clock.</param>
    public LicenseProvider(LicenseGrant installed, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(installed);
        ArgumentNullException.ThrowIfNull(time);
        Installed = installed;
        _time = time;
    }

    /// <summary>License installed on this server (may be expired).</summary>
    public LicenseGrant Installed { get; }

    /// <summary>Rights in force right now.</summary>
    public LicenseGrant Current => Installed.EffectiveAt(_time.GetUtcNow().UtcDateTime);

    /// <summary>Loads and verifies the license files.</summary>
    /// <param name="licensePath">Path to <c>license.json</c>; empty — Community.</param>
    /// <param name="signaturePath">Path to the signature; empty — <c>license.sig</c> next to the license.</param>
    /// <param name="installationId">Identifier of this installation, if configured.</param>
    /// <param name="verifier">License verifier with the trusted public key.</param>
    /// <param name="time">Clock.</param>
    /// <exception cref="LicenseException">Files are missing or the license terms do not match this installation.</exception>
    /// <exception cref="IntegrityViolationException">License signature is invalid.</exception>
    public static LicenseProvider Load(
        string? licensePath,
        string? signaturePath,
        Guid? installationId,
        SignedLicenseVerifier verifier,
        TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(verifier);
        ArgumentNullException.ThrowIfNull(time);

        if (string.IsNullOrWhiteSpace(licensePath))
        {
            return new LicenseProvider(LicenseGrant.Community, time);
        }

        string sigPath = string.IsNullOrWhiteSpace(signaturePath)
            ? Path.ChangeExtension(licensePath, ".sig")
            : signaturePath;

        if (!File.Exists(licensePath) || !File.Exists(sigPath))
        {
            throw new LicenseException(InfrastructureExceptionRegistry.LicenseFileMissing);
        }

        if (new FileInfo(licensePath).Length > SignedLicenseVerifier.MaxLicenseBytes)
        {
            throw new LicenseException(InfrastructureExceptionRegistry.LicenseMalformed);
        }

        LicenseGrant grant = verifier.Verify(
            File.ReadAllBytes(licensePath),
            File.ReadAllBytes(sigPath),
            installationId,
            time.GetUtcNow().UtcDateTime);

        return new LicenseProvider(grant, time);
    }
}
