namespace SecureVault.Identity.Domain.Enum;

/// <summary>Стан облікового запису.</summary>
public enum AccountStatus
{
    /// <summary>Активний: вхід і операції дозволені.</summary>
    Active = 0,

    /// <summary>Заблокований адміністратором: вхід і операції заборонені.</summary>
    Locked = 1
}
