using SecureVault.Identity.Domain.Exception;
using SecureVault.SharedKernel.Abstracts;

namespace SecureVault.Identity.Domain.ValueObject;

/// <summary>
/// Збережене представлення пароля — результат роботи спеціалізованого алгоритму
/// (Argon2id) разом із параметрами та сіллю. Відкритий пароль тут не зберігається.
/// </summary>
/// <remarks>
/// Invariants:
/// <list type="bullet">
/// <item>Іммутабельний.</item>
/// <item>Значення не порожнє.</item>
/// </list>
/// Домен не знає конкретного алгоритму — він лише інкапсулює вже обчислений хеш,
/// сформований реалізацією <c>IPasswordHasher</c> в Infrastructure.
/// </remarks>
public sealed class PasswordHashVO : AValueObject
{
    /// <summary>Закодований хеш пароля (алгоритм, параметри, сіль, результат).</summary>
    public string Value { get; }

    private PasswordHashVO(string value) => Value = value;

    /// <summary>Обгорнути вже обчислений хеш пароля.</summary>
    /// <exception cref="InvalidPasswordHashException">Порожнє значення.</exception>
    public static PasswordHashVO FromHash(string encodedHash)
    {
        if (string.IsNullOrWhiteSpace(encodedHash))
        {
            throw new InvalidPasswordHashException("Хеш пароля не може бути порожнім.");
        }

        return new PasswordHashVO(encodedHash);
    }

    /// <inheritdoc />
    protected override IEnumerable<object?> GetEqualityComponents()
    {
        yield return Value;
    }
}
