namespace SecureVault.SharedKernel.Abstracts;

/// <summary>
/// Базова доменна подія. Несе лише метадані (ідентифікатор події та час);
/// відкриті чи чутливі дані у події не передаються.
/// </summary>
public abstract class ADomainEvent
{
    /// <summary>Унікальний ідентифікатор події.</summary>
    public Guid EventId { get; } = Guid.NewGuid();

    /// <summary>Час настання події у UTC.</summary>
    public DateTime OccurredAtUtc { get; } = DateTime.UtcNow;
}
