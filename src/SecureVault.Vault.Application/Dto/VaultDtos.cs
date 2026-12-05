using System.Security.Cryptography;
using SecureVault.Vault.Domain.Entity;

namespace SecureVault.Vault.Application.Dto;

/// <summary>Метадані секрету. Ніколи не містять вмісту (ні відкритого, ні зашифрованого).</summary>
public sealed record SecretMetadataDTO(Guid Id, string Name, string Status, Guid OwnerId, DateTime CreatedAtUtc, DateTime? ExpiresAtUtc)
{
    public static SecretMetadataDTO From(SecretItem s)
        => new(s.Id.Value, s.Name.Value, s.Status.ToString(), s.OwnerId.Value, s.CreatedAtUtc, s.ExpiresAtUtc);
}

/// <summary>Розшифрований вміст для власника. <see cref="ToString"/> не розкриває значення (SP-7.7.2).</summary>
public sealed class SecretContentDTO(Guid id, byte[] value) : IDisposable
{
    public Guid Id { get; } = id;

    public byte[] Value { get; } = value;

    /// <summary>Обнулити буфер із відкритими даними (SP-7.4.5).</summary>
    public void Dispose() => CryptographicOperations.ZeroMemory(Value);

    /// <inheritdoc />
    public override string ToString() => $"SecretContent({Id}, ***)";
}

/// <summary>Обмеження ресурсів — атрибут ABAC (SP-7.9.2).</summary>
public sealed record VaultLimits(int MaxSecretsPerUser);
