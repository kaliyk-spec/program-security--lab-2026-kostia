using SecureVault.SharedKernel.Abstracts;

namespace SecureVault.SharedKernel.ValueObject;

/// <summary>
/// Базовий типізований ідентифікатор сутності на основі <see cref="Guid"/>.
/// </summary>
/// <remarks>
/// Invariants:
/// <list type="bullet">
/// <item>Іммутабельний.</item>
/// <item>Значення не може дорівнювати <see cref="Guid.Empty"/>.</item>
/// </list>
/// </remarks>
public abstract class AEntityIdVO : AValueObject
{
    /// <summary>Значення ідентифікатора.</summary>
    public Guid Value { get; }

    /// <param name="value">Валідний непорожній GUID.</param>
    /// <exception cref="ArgumentException">Значення дорівнює <see cref="Guid.Empty"/>.</exception>
    protected AEntityIdVO(Guid value)
    {
        if (value == Guid.Empty)
        {
            throw new ArgumentException("Ідентифікатор не може бути Guid.Empty.", nameof(value));
        }

        Value = value;
    }

    /// <inheritdoc />
    protected override IEnumerable<object?> GetEqualityComponents()
    {
        yield return Value;
    }

    /// <inheritdoc />
    public override string ToString() => Value.ToString();
}
