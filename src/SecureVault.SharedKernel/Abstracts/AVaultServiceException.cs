namespace SecureVault.SharedKernel.Abstracts;

/// <summary>
/// Єдиний базовий виняток проєкту. Кожен виняток несе типізований код у форматі
/// <c>SVS.&lt;Сегмент&gt;.&lt;Код&gt;</c> (наприклад <c>SVS.IDN.1</c>).
/// </summary>
public abstract class AVaultServiceException : Exception
{
    /// <summary>Повний код винятку, напр. <c>SVS.IDN.3</c>.</summary>
    public string Code { get; }

    /// <summary>Сегмент (бізнес-контекст), напр. <c>IDN</c>, <c>VAULT</c>, <c>INF</c>, <c>CORE</c>.</summary>
    public string Segment { get; }

    /// <param name="segment">Сегмент винятку.</param>
    /// <param name="code">Повний код у форматі SVS.&lt;Сегмент&gt;.&lt;Код&gt;.</param>
    /// <param name="message">Технічне повідомлення (не призначене для клієнта).</param>
    protected AVaultServiceException(string segment, string code, string message)
        : this(segment, code, message, null)
    {
    }

    /// <param name="segment">Сегмент винятку.</param>
    /// <param name="code">Повний код у форматі SVS.&lt;Сегмент&gt;.&lt;Код&gt;.</param>
    /// <param name="message">Технічне повідомлення (не призначене для клієнта).</param>
    /// <param name="innerException">Початковий виняток бібліотеки, якщо є (напр. <c>CryptographicException</c>).</param>
    protected AVaultServiceException(string segment, string code, string message, Exception? innerException)
        : base(message, innerException)
    {
        Segment = segment;
        Code = code;
    }
}
