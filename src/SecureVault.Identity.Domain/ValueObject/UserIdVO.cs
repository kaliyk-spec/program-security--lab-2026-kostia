using SecureVault.SharedKernel.ValueObject;

namespace SecureVault.Identity.Domain.ValueObject;

/// <summary>
/// Внутрішній ідентифікатор користувача. Використовується для власності секретів,
/// авторизації та аудиту; ніколи не приймається від клієнта.
/// </summary>
/// <remarks>Invariants: іммутабельний; валідний непорожній GUID.</remarks>
public sealed class UserIdVO : AEntityIdVO
{
    private UserIdVO(Guid value) : base(value)
    {
    }

    /// <summary>Згенерувати новий ідентифікатор користувача.</summary>
    public static UserIdVO New() => new(Guid.NewGuid());

    /// <summary>Відтворити ідентифікатор зі сховища.</summary>
    public static UserIdVO From(Guid value) => new(value);
}
