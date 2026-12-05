using SecureVault.Identity.Domain.ValueObject;
using SecureVault.Vault.Domain.Entity;
using SecureVault.Vault.Domain.ValueObject;

namespace SecureVault.Vault.Domain.OutsourceContract;

/// <summary>Контракт персистенсу <see cref="SecretItem"/>.</summary>
public interface ISecretRepository
{
    /// <summary>Знайти секрет за id незалежно від власника; власника перевіряє <c>SecretOwnershipDPolicy</c>.</summary>
    Task<SecretItem?> GetByIdAsync(SecretIdVO id, CancellationToken ct = default);

    Task<IReadOnlyList<SecretItem>> ListByOwnerAsync(UserIdVO ownerId, CancellationToken ct = default);

    Task<IReadOnlyList<SecretItem>> ListAllAsync(CancellationToken ct = default);

    Task<int> CountByOwnerAsync(UserIdVO ownerId, CancellationToken ct = default);

    Task AddAsync(SecretItem secret, CancellationToken ct = default);

    Task UpdateAsync(SecretItem secret, CancellationToken ct = default);

    Task DeleteAsync(SecretIdVO id, CancellationToken ct = default);
}

/// <summary>Журнал аудиту Vault: лише додавання (append-only, SP-7.6.3).</summary>
public interface IVaultAuditLogRepository
{
    Task AppendAsync(AuditLog record, CancellationToken ct = default);
}

/// <summary>Envelope-шифрування AES-256-GCM; AAD = <c>SecretId</c> + <c>OwnerId</c> (SP-7.4.3).</summary>
public interface ICryptoProvider
{
    /// <summary>Активна версія майстер-ключа — нею шифруються всі нові дані.</summary>
    int ActiveKeyVersion { get; }

    /// <summary>Зашифрувати новим ключем даних (DEK) і новим nonce активною версією майстер-ключа.</summary>
    EncryptedDataVO Encrypt(byte[] plaintext, SecretIdVO secretId, UserIdVO ownerId);

    /// <summary>Розшифрувати; помилка, якщо змінено будь-яке поле або AAD не збігається.</summary>
    byte[] Decrypt(EncryptedDataVO data, SecretIdVO secretId, UserIdVO ownerId);

    /// <summary>
    /// Ротація: перешифрувати лише ключ даних (DEK) активною версією майстер-ключа.
    /// Вміст секрету не розшифровується; <c>Ciphertext</c>, <c>Nonce</c>, <c>Tag</c> не змінюються.
    /// </summary>
    EncryptedDataVO RewrapDataKey(EncryptedDataVO data, SecretIdVO secretId);
}

/// <summary>Серверне джерело часу UTC (SP-7.9.3) — контекстний атрибут <c>nowUtc</c>.</summary>
public interface IClock
{
    DateTime UtcNow { get; }
}
