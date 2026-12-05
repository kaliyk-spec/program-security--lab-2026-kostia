using SecureVault.Infrastructure.Exception.Registry;
using SecureVault.SharedKernel.Abstracts;

namespace SecureVault.Infrastructure.Exception.Abstracts;

/// <summary>
/// Base class for all infrastructure exceptions (segment <c>INF</c>). Carries a typed code from
/// <see cref="InfrastructureExceptionRegistry"/>. Messages never contain keys, MACs or payloads (SP-7.7.2).
/// </summary>
/// <remarks>
/// Derives from <see cref="AVaultServiceException"/>, so Application use cases treat a failed integrity check like
/// any other denial: the operation is refused and an audit record with reason <c>SVS.INF.10</c> is written
/// (integrity_strategy.md §4) without Application referencing Infrastructure.
/// </remarks>
public abstract class AInfrastructureException : AVaultServiceException
{
    /// <summary>Segment of infrastructure codes.</summary>
    public const string InfrastructureSegment = "INF";

    /// <summary>Creates the exception.</summary>
    /// <param name="code">Registry code.</param>
    /// <param name="message">Generic message without sensitive data.</param>
    /// <param name="innerException">Original library exception, if any.</param>
    protected AInfrastructureException(
        InfrastructureExceptionRegistry code,
        string message,
        System.Exception? innerException = null)
        : base(InfrastructureSegment, ToFullCode(code), message, innerException)
    {
        Code = code;
    }

    /// <summary>Typed registry code (the inherited string <see cref="AVaultServiceException.Code"/> is <see cref="FullCode"/>).</summary>
    public new InfrastructureExceptionRegistry Code { get; }

    /// <summary>Full public code, e.g. <c>SVS.INF.10</c>.</summary>
    public string FullCode => ToFullCode(Code);

    private static string ToFullCode(InfrastructureExceptionRegistry code) => $"SVS.{InfrastructureSegment}.{(int)code}";
}
