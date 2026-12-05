using SecureVault.SharedKernel.ValueObject;

namespace SecureVault.Vault.Domain.ValueObject;

/// <summary>Ідентифікатор секрету.</summary>
/// <remarks>Invariants: іммутабельний; валідний непорожній GUID.</remarks>
public sealed class SecretIdVO : AEntityIdVO
{
    private SecretIdVO(Guid value) : base(value)
    {
    }

    /// <summary>Згенерувати новий ідентифікатор.</summary>
    public static SecretIdVO New() => new(Guid.NewGuid());

    /// <summary>Відтворити ідентифікатор (зі сховища або запиту).</summary>
    public static SecretIdVO From(Guid value) => new(value);
}

/// <summary>Ідентифікатор запису аудиту.</summary>
/// <remarks>Invariants: іммутабельний; валідний непорожній GUID.</remarks>
public sealed class AuditIdVO : AEntityIdVO
{
    private AuditIdVO(Guid value) : base(value)
    {
    }

    /// <summary>Згенерувати новий ідентифікатор.</summary>
    public static AuditIdVO New() => new(Guid.NewGuid());
}
