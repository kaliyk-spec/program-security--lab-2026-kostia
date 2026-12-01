namespace SecureVault.SharedKernel.Abstracts;

/// <summary>
/// Базовий клас сутності. Накопичує доменні події, які інфраструктура/хендлер
/// витягує (<see cref="PullEvents"/>) після фіксації транзакції.
/// </summary>
public abstract class AEntity
{
    private readonly List<ADomainEvent> _domainEvents = new();

    /// <summary>Поточні незабрані доменні події (лише для читання).</summary>
    public IReadOnlyCollection<ADomainEvent> DomainEvents => _domainEvents.AsReadOnly();

    /// <summary>Зареєструвати доменну подію всередині агрегату.</summary>
    protected void Raise(ADomainEvent domainEvent) => _domainEvents.Add(domainEvent);

    /// <summary>Повернути накопичені події та очистити внутрішній буфер.</summary>
    public IReadOnlyCollection<ADomainEvent> PullEvents()
    {
        var pulled = _domainEvents.ToArray();
        _domainEvents.Clear();
        return pulled;
    }
}
