using SecureVault.Identity.Domain.Exception.Registry;
using SecureVault.SharedKernel.Abstracts;

namespace SecureVault.Identity.Domain.Exception.Abstracts;

/// <summary>Базовий доменний виняток сегмента Identity.</summary>
public abstract class AIdentityException : AVaultServiceException
{
    /// <param name="code">Код із <see cref="IdentityExceptionRegistry"/>.</param>
    /// <param name="message">Технічне повідомлення.</param>
    protected AIdentityException(string code, string message)
        : base(IdentityExceptionRegistry.Segment, code, message)
    {
    }
}
