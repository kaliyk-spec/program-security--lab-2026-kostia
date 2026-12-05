using SecureVault.Infrastructure.Exception;

namespace SecureVault.Infrastructure.Licensing;

/// <summary>Number of user accounts occupying license seats.</summary>
public interface IUserSeatCounter
{
    /// <summary>Counts all accounts, locked ones included.</summary>
    /// <param name="ct">Cancellation token.</param>
    Task<int> CountAsync(CancellationToken ct = default);
}

/// <summary>
/// Server-side enforcement of license terms at the moment of the operation
/// (registration — seat limit; paid operations — feature list).
/// </summary>
public sealed class LicenseGuard
{
    private readonly LicenseProvider _licenses;
    private readonly IUserSeatCounter _seats;

    /// <summary>Creates the guard.</summary>
    /// <param name="licenses">Installed license.</param>
    /// <param name="seats">Seat counter.</param>
    public LicenseGuard(LicenseProvider licenses, IUserSeatCounter seats)
    {
        ArgumentNullException.ThrowIfNull(licenses);
        ArgumentNullException.ThrowIfNull(seats);
        _licenses = licenses;
        _seats = seats;
    }

    /// <summary>Allows creating one more account only within the seat limit of the current license.</summary>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="LicenseException"><c>SVS.INF.26</c>.</exception>
    public async Task EnsureUserSeatAvailableAsync(CancellationToken ct = default)
    {
        LicenseGrant current = _licenses.Current;
        current.RequireUserSeat(await _seats.CountAsync(ct));
    }

    /// <summary>Allows a paid operation only if the current license includes the feature.</summary>
    /// <param name="feature">Feature name (<see cref="LicenseFeatures"/>).</param>
    /// <exception cref="LicenseException"><c>SVS.INF.25</c>.</exception>
    public void RequireFeature(string feature) => _licenses.Current.RequireFeature(feature);
}
