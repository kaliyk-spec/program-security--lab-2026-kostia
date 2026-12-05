using SecureVault.Identity.Domain.ValueObject;
using SecureVault.SharedKernel.Abstracts;
using SecureVault.Vault.Domain.Enum;
using SecureVault.Vault.Domain.Exception;
using SecureVault.Vault.Domain.Exception.Registry;
using SecureVault.Vault.Domain.Policy;
using SecureVault.Vault.Domain.ValueObject;

namespace SecureVault.Vault.Domain.Entity;

/// <summary>Секрет (Aggregate Root модуля Vault).</summary>
/// <remarks>
/// Invariants:
/// <list type="bullet">
/// <item><c>Id</c> та <c>OwnerId</c> іммутабельні; <c>OwnerId</c> задається з контексту автентифікації при створенні.</item>
/// <item><c>EncryptedPayload</c> ніколи не містить відкритих даних.</item>
/// <item>Створюється лише у статусі <c>Active</c>; статус змінюється лише методами, що застосовують доменні політики.</item>
/// <item>Якщо задано <c>ExpiresAtUtc</c>, він пізніший за момент створення / оновлення.</item>
/// </list>
/// </remarks>
public sealed class SecretItem : AEntity
{
    /// <summary>Ідентифікатор секрету.</summary>
    public SecretIdVO Id { get; }

    /// <summary>Власник — єдиний суб'єкт, якому дозволені операції над секретом.</summary>
    public UserIdVO OwnerId { get; }

    public SecretNameVO Name { get; private set; }

    public EncryptedDataVO EncryptedPayload { get; private set; }

    public SecretStatus Status { get; private set; }

    public DateTime CreatedAtUtc { get; }

    public DateTime? ExpiresAtUtc { get; private set; }

    private SecretItem(SecretIdVO id, UserIdVO ownerId, SecretNameVO name, EncryptedDataVO payload,
        SecretStatus status, DateTime createdAtUtc, DateTime? expiresAtUtc)
    {
        Id = id;
        OwnerId = ownerId;
        Name = name;
        EncryptedPayload = payload;
        Status = status;
        CreatedAtUtc = createdAtUtc;
        ExpiresAtUtc = expiresAtUtc;
    }

    /// <summary>Створити новий секрет у статусі <c>Active</c>.</summary>
    /// <exception cref="SecretStateException"><c>InvalidExpiration</c>.</exception>
    public static SecretItem Create(SecretIdVO id, UserIdVO ownerId, SecretNameVO name, EncryptedDataVO payload,
        DateTime nowUtc, DateTime? expiresAtUtc)
    {
        ReactivateSecretDPolicy.Ensure(expiresAtUtc, nowUtc);
        return new SecretItem(id, ownerId, name, payload, SecretStatus.Active, nowUtc, expiresAtUtc);
    }

    /// <summary>Відтворити секрет зі сховища.</summary>
    public static SecretItem Restore(SecretIdVO id, UserIdVO ownerId, SecretNameVO name, EncryptedDataVO payload,
        SecretStatus status, DateTime createdAtUtc, DateTime? expiresAtUtc)
        => new(id, ownerId, name, payload, status, createdAtUtc, expiresAtUtc);

    /// <summary>Чи є користувач власником.</summary>
    public bool IsOwnedBy(UserIdVO userId) => OwnerId == userId;

    /// <summary>Чи минув строк дії на заданий момент.</summary>
    public bool IsExpiredAt(DateTime nowUtc) => ExpiresAtUtc is { } expires && expires <= nowUtc;

    /// <summary>Замінити вміст; секрет <c>Expired</c> повертається в <c>Active</c>.</summary>
    /// <param name="payload">Новий зашифрований вміст.</param>
    /// <param name="newExpiresAtUtc">Новий строк дії або <c>null</c>, щоб залишити поточний.</param>
    /// <param name="nowUtc">Серверний час UTC.</param>
    /// <exception cref="SecretStateException"><c>SecretRevoked</c> або <c>InvalidExpiration</c>.</exception>
    public void ReplacePayload(EncryptedDataVO payload, DateTime? newExpiresAtUtc, DateTime nowUtc)
    {
        ModifySecretDPolicy.Ensure(this);
        DateTime? effective = newExpiresAtUtc ?? ExpiresAtUtc;
        ReactivateSecretDPolicy.Ensure(effective, nowUtc);

        EncryptedPayload = payload;
        ExpiresAtUtc = effective;
        Status = SecretStatus.Active;
    }

    /// <summary>Змінити або прибрати строк дії; секрет <c>Expired</c> повертається в <c>Active</c>.</summary>
    /// <exception cref="SecretStateException"><c>SecretRevoked</c> або <c>InvalidExpiration</c>.</exception>
    public void ChangeExpiration(DateTime? newExpiresAtUtc, DateTime nowUtc)
    {
        ModifySecretDPolicy.Ensure(this);
        ReactivateSecretDPolicy.Ensure(newExpiresAtUtc, nowUtc);

        ExpiresAtUtc = newExpiresAtUtc;
        Status = SecretStatus.Active;
    }

    /// <summary>Перейменувати (статус не змінюється).</summary>
    /// <exception cref="SecretStateException"><c>SecretRevoked</c>.</exception>
    public void Rename(SecretNameVO name)
    {
        ModifySecretDPolicy.Ensure(this);
        Name = name;
    }

    /// <summary>Відкликати (термінальний стан).</summary>
    /// <exception cref="SecretStateException"><c>SecretRevoked</c>.</exception>
    public void Revoke()
    {
        RevokeSecretDPolicy.Ensure(this);
        Status = SecretStatus.Revoked;
    }

    /// <summary>
    /// Системна ротація ключа: замінює загорнутий ключ даних і версію майстер-ключа.
    /// Дозволена в будь-якому статусі (зокрема <c>Revoked</c>), щоб стару версію ключа можна було видалити.
    /// Статус і строк дії не змінюються.
    /// </summary>
    /// <param name="rewrapped">Результат <c>ICryptoProvider.RewrapDataKey</c>.</param>
    /// <exception cref="InvalidSecretDataException"><c>InvalidEncryptedData</c>: змінено шифротекст вмісту.</exception>
    public void RotateDataKey(EncryptedDataVO rewrapped)
    {
        ArgumentNullException.ThrowIfNull(rewrapped);
        if (!EncryptedPayload.HasSamePayloadAs(rewrapped))
        {
            throw new InvalidSecretDataException(VaultExceptionRegistry.InvalidEncryptedData);
        }

        EncryptedPayload = rewrapped;
    }

    /// <summary>Системний перехід <c>Active → Expired</c>.</summary>
    /// <exception cref="SecretStateException"><c>InvalidStatusTransition</c>.</exception>
    public void MarkExpired(DateTime nowUtc)
    {
        ExpireSecretDPolicy.Ensure(this, nowUtc);
        Status = SecretStatus.Expired;
    }
}
