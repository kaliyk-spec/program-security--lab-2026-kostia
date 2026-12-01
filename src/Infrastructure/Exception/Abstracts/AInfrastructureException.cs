using SecureVault.Infrastructure.Exception.Registry;

namespace SecureVault.Infrastructure.Exception.Abstracts;

/// <summary>
/// Base class for all infrastructure exceptions. Carries a typed code from
/// <see cref="InfrastructureExceptionRegistry"/>. Messages never contain keys, MACs or payloads (SP-7.7.2).
/// </summary>
/// <remarks>Will derive from <c>AVaultServiceException</c> once <c>Domain/SharedKernel</c> is implemented.</remarks>
public abstract class AInfrastructureException : System.Exception
{
    /// <summary>Creates the exception.</summary>
    /// <param name="code">Registry code.</param>
    /// <param name="message">Generic message without sensitive data.</param>
    /// <param name="innerException">Original library exception, if any.</param>
    protected AInfrastructureException(
        InfrastructureExceptionRegistry code,
        string message,
        System.Exception? innerException = null)
        : base(message, innerException)
    {
        Code = code;
    }

    /// <summary>Typed registry code.</summary>
    public InfrastructureExceptionRegistry Code { get; }

    /// <summary>Full public code, e.g. <c>SVS.INF.10</c>.</summary>
    public string FullCode => $"SVS.INF.{(int)Code}";
}
