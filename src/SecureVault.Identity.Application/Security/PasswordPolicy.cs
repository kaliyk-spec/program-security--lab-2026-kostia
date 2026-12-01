namespace SecureVault.Identity.Application.Security;

/// <summary>
/// Перевірка складності пароля при реєстрації та зміні (SP-7.2.4, T-15):
/// мінімальна довжина 12, відсутність у короткому списку поширених паролів.
/// </summary>
public static class PasswordPolicy
{
    /// <summary>Мінімальна довжина пароля.</summary>
    public const int MinLength = 12;

    private static readonly HashSet<string> CommonPasswords = new(StringComparer.OrdinalIgnoreCase)
    {
        "password", "123456", "123456789", "qwerty", "111111",
        "12345678", "abc123", "password1", "1234567890", "qwerty123",
        "000000", "iloveyou", "admin", "welcome", "monkey"
    };

    /// <summary>Чи відповідає пароль політиці складності.</summary>
    public static bool IsAcceptable(string password, out string reason)
    {
        if (string.IsNullOrEmpty(password) || password.Length < MinLength)
        {
            reason = $"Пароль має містити щонайменше {MinLength} символів.";
            return false;
        }

        if (CommonPasswords.Contains(password))
        {
            reason = "Пароль надто поширений.";
            return false;
        }

        reason = string.Empty;
        return true;
    }
}
