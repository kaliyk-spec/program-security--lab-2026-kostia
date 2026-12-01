using SecureVault.Infrastructure.Exception.Abstracts;
using SecureVault.Infrastructure.Exception.Registry;

namespace SecureVault.Infrastructure.Exception;

/// <summary>
/// Master key is missing, malformed or does not match its key check value.
/// The application must not start / must refuse crypto operations (SP-6.4, SP-7.4.6, T-05, T-32).
/// </summary>
public sealed class MasterKeyException : AInfrastructureException
{
    /// <summary>Creates the exception.</summary>
    /// <param name="code">One of the <c>MasterKey*</c> registry codes.</param>
    /// <param name="keyVersion">Key version concerned (not secret).</param>
    public MasterKeyException(InfrastructureExceptionRegistry code, int keyVersion)
        : base(code, $"Master key v{keyVersion} is unavailable or invalid.")
    {
        KeyVersion = keyVersion;
    }

    /// <summary>Key version concerned.</summary>
    public int KeyVersion { get; }
}
