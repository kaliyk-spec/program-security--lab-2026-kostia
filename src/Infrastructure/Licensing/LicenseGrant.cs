using SecureVault.Infrastructure.Exception;
using SecureVault.Infrastructure.Exception.Registry;

namespace SecureVault.Infrastructure.Licensing;

/// <summary>
/// Rights granted to this installation: either the free Community tier or a verified Pro license.
/// </summary>
/// <remarks>
/// Invariants: Community has no expiry, no features and <see cref="CommunityMaxUsers"/> seats;
/// a Pro grant is created only from a license whose signature has been verified.
/// </remarks>
public sealed class LicenseGrant
{
    /// <summary>User accounts allowed without a license.</summary>
    public const int CommunityMaxUsers = 5;

    private readonly HashSet<string> _features;

    private LicenseGrant(
        LicenseEdition edition,
        Guid? licenseId,
        string licensee,
        DateTime? expiresAtUtc,
        int maxUsers,
        IEnumerable<string> features)
    {
        Edition = edition;
        LicenseId = licenseId;
        Licensee = licensee;
        ExpiresAtUtc = expiresAtUtc;
        MaxUsers = maxUsers;
        _features = new HashSet<string>(features, StringComparer.Ordinal);
    }

    /// <summary>Free tier: unlimited time, limited seats, no paid features.</summary>
    public static LicenseGrant Community { get; } =
        new(LicenseEdition.Community, null, "Community", null, CommunityMaxUsers, Array.Empty<string>());

    /// <summary>Edition.</summary>
    public LicenseEdition Edition { get; }

    /// <summary>License identifier; <c>null</c> for Community.</summary>
    public Guid? LicenseId { get; }

    /// <summary>License owner.</summary>
    public string Licensee { get; }

    /// <summary>End of the subscription; <c>null</c> for Community.</summary>
    public DateTime? ExpiresAtUtc { get; }

    /// <summary>Maximum number of user accounts.</summary>
    public int MaxUsers { get; }

    /// <summary>Licensed features.</summary>
    public IReadOnlyCollection<string> Features => _features;

    /// <summary>Builds a Pro grant from a verified license document.</summary>
    /// <param name="document">Document whose signature and fields have been checked.</param>
    /// <param name="edition">Parsed edition.</param>
    internal static LicenseGrant FromVerified(LicenseDocument document, LicenseEdition edition) =>
        new(edition, document.LicenseId, document.Licensee!, document.ExpiresAt.UtcDateTime,
            document.MaxUsers, document.Features!);

    /// <summary>Whether the subscription period is over.</summary>
    /// <param name="nowUtc">Current UTC time.</param>
    public bool IsExpiredAt(DateTime nowUtc) => ExpiresAtUtc is { } expires && nowUtc >= expires;

    /// <summary>Rights in force at <paramref name="nowUtc"/>: an expired subscription falls back to Community (data stays accessible).</summary>
    /// <param name="nowUtc">Current UTC time.</param>
    public LicenseGrant EffectiveAt(DateTime nowUtc) => IsExpiredAt(nowUtc) ? Community : this;

    /// <summary>Whether a feature is licensed.</summary>
    /// <param name="feature">Feature name.</param>
    public bool HasFeature(string feature) => _features.Contains(feature);

    /// <summary>Denies the operation if the feature is not licensed.</summary>
    /// <param name="feature">Feature name.</param>
    /// <exception cref="LicenseException"><c>SVS.INF.25</c>.</exception>
    public void RequireFeature(string feature)
    {
        if (!HasFeature(feature))
        {
            throw new LicenseException(InfrastructureExceptionRegistry.LicenseFeatureNotAvailable);
        }
    }

    /// <summary>Denies creating one more account when all seats are taken.</summary>
    /// <param name="currentUsers">Existing accounts (locked ones included).</param>
    /// <exception cref="LicenseException"><c>SVS.INF.26</c>.</exception>
    public void RequireUserSeat(int currentUsers)
    {
        if (currentUsers >= MaxUsers)
        {
            throw new LicenseException(InfrastructureExceptionRegistry.LicenseUserLimitReached);
        }
    }
}
