namespace SecureVault.Vault.Domain.Enum;

/// <summary>Стан життєвого циклу секрету (business_logic.md, Status Lifecycle).</summary>
public enum SecretStatus
{
    /// <summary>Доступний власнику, поки не минув <c>expiresAtUtc</c>.</summary>
    Active = 0,

    /// <summary>Термінальний: не читається, не змінюється, не реактивується.</summary>
    Revoked = 1,

    /// <summary>Виставляється системою; читання заблоковане до оновлення власником.</summary>
    Expired = 2
}

/// <summary>Дії, що фіксуються в аудиті (SP-7.6.1).</summary>
public enum AuditAction
{
    Stored = 0,
    Accessed = 1,
    Updated = 2,
    Renamed = 3,
    ExpirationChanged = 4,
    Revoked = 5,
    Expired = 6,
    Deleted = 7,
    MetadataListed = 8,

    /// <summary>Ключ даних перешифровано новою версією майстер-ключа (ротація, crypto_strategy.md розд. 5).</summary>
    KeyRotated = 9
}

/// <summary>Результат дії: успіх або відмова в доступі (<c>ACCESS_DENIED</c>, T-25).</summary>
public enum AuditResult
{
    Success = 0,
    Denied = 1
}
