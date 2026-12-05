using SecureVault.SharedKernel.Abstracts;
using SecureVault.Vault.Domain.Exception.Registry;

namespace SecureVault.Vault.Domain.Exception.Abstracts;

/// <summary>Базовий доменний виняток сегмента Vault.</summary>
public abstract class AVaultException : AVaultServiceException
{
    /// <param name="code">Код із <see cref="VaultExceptionRegistry"/>.</param>
    /// <param name="message">Загальне повідомлення без чутливих даних (SP-7.7.1).</param>
    protected AVaultException(string code, string message)
        : base(VaultExceptionRegistry.Segment, code, message)
    {
    }
}
