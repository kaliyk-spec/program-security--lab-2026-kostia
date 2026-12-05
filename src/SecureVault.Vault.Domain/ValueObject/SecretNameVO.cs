using System.Text.RegularExpressions;
using SecureVault.SharedKernel.Abstracts;
using SecureVault.Vault.Domain.Exception;
using SecureVault.Vault.Domain.Exception.Registry;

namespace SecureVault.Vault.Domain.ValueObject;

/// <summary>Читабельна назва секрету.</summary>
/// <remarks>
/// Invariants:
/// <list type="bullet">
/// <item>Іммутабельний.</item>
/// <item>Довжина 3–100 символів.</item>
/// <item>Дозволені символи: <c>a-z A-Z 0-9 - _ .</c>.</item>
/// </list>
/// </remarks>
public sealed partial class SecretNameVO : AValueObject
{
    /// <summary>Значення назви.</summary>
    public string Value { get; }

    private SecretNameVO(string value) => Value = value;

    /// <summary>Створити назву з перевіркою інваріантів.</summary>
    /// <exception cref="InvalidSecretDataException">Назва не відповідає правилам.</exception>
    public static SecretNameVO Create(string raw)
    {
        if (string.IsNullOrEmpty(raw) || !NamePattern().IsMatch(raw))
        {
            throw new InvalidSecretDataException(VaultExceptionRegistry.InvalidSecretName);
        }

        return new SecretNameVO(raw);
    }

    /// <inheritdoc />
    protected override IEnumerable<object?> GetEqualityComponents()
    {
        yield return Value;
    }

    /// <inheritdoc />
    public override string ToString() => Value;

    [GeneratedRegex("^[a-zA-Z0-9._-]{3,100}$")]
    private static partial Regex NamePattern();
}
