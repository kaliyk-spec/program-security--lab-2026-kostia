using SecureVault.Infrastructure.Exception.Abstracts;
using SecureVault.Infrastructure.Exception.Registry;

namespace SecureVault.Infrastructure.Exception;

/// <summary>
/// License terms are not met or the license file is unusable (codes <c>SVS.INF.20</c>…<c>SVS.INF.26</c>).
/// A modified license is reported as <see cref="IntegrityViolationException"/> with <see cref="IntegritySubject.License"/>.
/// </summary>
public sealed class LicenseException : AInfrastructureException
{
    /// <summary>Creates the exception.</summary>
    /// <param name="code">One of the <c>License*</c> registry codes.</param>
    public LicenseException(InfrastructureExceptionRegistry code)
        : base(code, MessageFor(code))
    {
    }

    private static string MessageFor(InfrastructureExceptionRegistry code) => code switch
    {
        InfrastructureExceptionRegistry.LicenseFeatureNotAvailable => "Функція недоступна в поточній редакції ліцензії.",
        InfrastructureExceptionRegistry.LicenseUserLimitReached => "Досягнуто ліміту облікових записів ліцензії.",
        _ => "Ліцензія недійсна.",
    };
}

/// <summary>
/// Release manifest is unusable or describes an older release (codes <c>SVS.INF.30</c>…<c>SVS.INF.32</c>).
/// A modified manifest or package is reported as <see cref="IntegrityViolationException"/> with
/// <see cref="IntegritySubject.ReleaseArtifact"/>.
/// </summary>
public sealed class ReleaseManifestException : AInfrastructureException
{
    /// <summary>Creates the exception.</summary>
    /// <param name="code">One of the <c>Release*</c> registry codes.</param>
    public ReleaseManifestException(InfrastructureExceptionRegistry code)
        : base(code, "Оновлення відхилено.")
    {
    }
}
