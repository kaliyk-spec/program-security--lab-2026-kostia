using System.Text.RegularExpressions;
using SecureVault.Identity.Domain.Exception;
using SecureVault.SharedKernel.Abstracts;

namespace SecureVault.Identity.Domain.ValueObject;

/// <summary>
/// Публічний логін користувача для входу.
/// </summary>
/// <remarks>
/// Invariants:
/// <list type="bullet">
/// <item>Іммутабельний.</item>
/// <item>Довжина 3–32 символи.</item>
/// <item>Дозволені символи: <c>a-z 0-9 _ -</c>.</item>
/// <item>Зберігається у нижньому регістрі (унікальність без урахування регістру).</item>
/// </list>
/// </remarks>
public sealed partial class UsernameVO : AValueObject
{
    /// <summary>Нормалізоване (нижній регістр) значення логіна.</summary>
    public string Value { get; }

    private UsernameVO(string value) => Value = value;

    /// <summary>Створити логін із перевіркою інваріантів.</summary>
    /// <exception cref="InvalidUsernameException">Логін не відповідає правилам.</exception>
    public static UsernameVO Create(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            throw new InvalidUsernameException("Логін не може бути порожнім.");
        }

        var normalized = raw.Trim().ToLowerInvariant();

        if (normalized.Length is < 3 or > 32 || !UsernamePattern().IsMatch(normalized))
        {
            throw new InvalidUsernameException(
                "Логін має містити 3–32 символи з набору a-z, 0-9, '_' або '-'.");
        }

        return new UsernameVO(normalized);
    }

    /// <inheritdoc />
    protected override IEnumerable<object?> GetEqualityComponents()
    {
        yield return Value;
    }

    /// <inheritdoc />
    public override string ToString() => Value;

    [GeneratedRegex("^[a-z0-9_-]{3,32}$")]
    private static partial Regex UsernamePattern();
}
