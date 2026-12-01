namespace SecureVault.SharedKernel.Abstracts;

/// <summary>
/// Базовий клас для об'єктів-значень (Value Object). Рівність визначається
/// за значенням усіх компонентів, а не за посиланням.
/// </summary>
public abstract class AValueObject
{
    /// <summary>Компоненти, що беруть участь у порівнянні на рівність.</summary>
    protected abstract IEnumerable<object?> GetEqualityComponents();

    /// <inheritdoc />
    public override bool Equals(object? obj)
    {
        if (obj is null || obj.GetType() != GetType())
        {
            return false;
        }

        var other = (AValueObject)obj;
        return GetEqualityComponents().SequenceEqual(other.GetEqualityComponents());
    }

    /// <inheritdoc />
    public override int GetHashCode()
    {
        var hash = new HashCode();
        foreach (var component in GetEqualityComponents())
        {
            hash.Add(component);
        }

        return hash.ToHashCode();
    }

    public static bool operator ==(AValueObject? left, AValueObject? right) => Equals(left, right);

    public static bool operator !=(AValueObject? left, AValueObject? right) => !Equals(left, right);
}
