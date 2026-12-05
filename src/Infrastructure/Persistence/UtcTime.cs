namespace SecureVault.Infrastructure.Persistence;

/// <summary>Brings timestamps to <see cref="DateTimeKind.Utc"/> before they enter a MAC (canonical encoding requires UTC).</summary>
internal static class UtcTime
{
    /// <summary>Local → converted; Unspecified → treated as UTC (the domain only works with server UTC, SP-7.9.3).</summary>
    /// <param name="value">Timestamp.</param>
    public static DateTime Normalize(DateTime value) => value.Kind switch
    {
        DateTimeKind.Utc => value,
        DateTimeKind.Local => value.ToUniversalTime(),
        _ => DateTime.SpecifyKind(value, DateTimeKind.Utc),
    };
}
