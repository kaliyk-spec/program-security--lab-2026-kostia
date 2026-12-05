using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using SecureVault.Infrastructure.Exception;

namespace SecureVault.Infrastructure.Security;

/// <summary>
/// Налаштування протидії втручанню у виконання (anti_tamper_strategy.md). За замовчуванням усе вимкнено,
/// тому локальна розробка, відладка (F5) та тести не зачіпаються; механізми вмикаються в продакшн-конфігурації.
/// </summary>
public sealed record AntiTamperOptions
{
    /// <summary>Чи застосовувати перевірки взагалі (<c>Security:AntiTamper:Enabled</c>).</summary>
    public bool Enabled { get; init; }

    /// <summary>Виявляти під'єднаний відладчик (AT-4).</summary>
    public bool DetectDebugger { get; init; } = true;

    /// <summary>
    /// Очікуваний SHA-256 образу збірки (hex). У продакшні береться з підписаного маніфесту релізу (I-8).
    /// Порожнє — перевірка образу пропускається (dev/test).
    /// </summary>
    public string? ExpectedImageDigestHex { get; init; }
}

/// <summary>
/// Протидія динамічному аналізу та підміні образу (AT-3, AT-4). Усі перевірки активні лише коли
/// <see cref="AntiTamperOptions.Enabled"/> = <c>true</c>; інакше методи — безпечні no-op.
/// </summary>
public static class AntiTamperGuard
{
    /// <summary>SHA-256 файла виконуваної збірки у hex; порожньо, якщо образу немає на диску (single-file).</summary>
    /// <param name="assemblyPath">Шлях до збірки; за замовчуванням — поточна виконувана збірка.</param>
    public static string ComputeImageDigestHex(string? assemblyPath = null)
    {
        assemblyPath ??= Assembly.GetExecutingAssembly().Location;
        if (string.IsNullOrEmpty(assemblyPath) || !File.Exists(assemblyPath))
        {
            return string.Empty;
        }

        using FileStream stream = File.OpenRead(assemblyPath);
        return Convert.ToHexString(SHA256.HashData(stream));
    }

    /// <summary>
    /// Застосовує перевірки протидії РЕ. Виявлення відладчика або розбіжність образу із еталоном —
    /// <see cref="IntegrityViolationException"/> (<see cref="IntegritySubject.RuntimeImage"/>), старт зупиняється
    /// (fail securely, SP-4.5). За вимкнених опцій — нічого не робить.
    /// </summary>
    /// <param name="options">Налаштування.</param>
    /// <param name="debuggerAttached">Інжектований датчик відладчика (для тестів); типово — <see cref="Debugger.IsAttached"/>.</param>
    public static void Enforce(AntiTamperOptions options, Func<bool>? debuggerAttached = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!options.Enabled)
        {
            return;
        }

        debuggerAttached ??= static () => Debugger.IsAttached;
        if (options.DetectDebugger && debuggerAttached())
        {
            throw new IntegrityViolationException(IntegritySubject.RuntimeImage);
        }

        if (string.IsNullOrWhiteSpace(options.ExpectedImageDigestHex))
        {
            return;
        }

        string actualHex = ComputeImageDigestHex();
        if (actualHex.Length == 0)
        {
            return; // образу немає на диску (single-file) — покладаємось на підпис релізу (I-8)
        }

        byte[] actual = Convert.FromHexString(actualHex);
        byte[] expected;
        try
        {
            expected = Convert.FromHexString(options.ExpectedImageDigestHex.Trim());
        }
        catch (FormatException)
        {
            throw new IntegrityViolationException(IntegritySubject.RuntimeImage);
        }

        if (actual.Length != expected.Length || !CryptographicOperations.FixedTimeEquals(actual, expected))
        {
            throw new IntegrityViolationException(IntegritySubject.RuntimeImage);
        }
    }
}
