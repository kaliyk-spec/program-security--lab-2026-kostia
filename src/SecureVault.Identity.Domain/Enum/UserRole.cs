namespace SecureVault.Identity.Domain.Enum;

/// <summary>Роль суб'єкта у системі (RBAC).</summary>
public enum UserRole
{
    /// <summary>Звичайний користувач: керує лише власними секретами.</summary>
    User = 0,

    /// <summary>Адміністратор: перегляд метаданих і блокування облікових записів.
    /// Не має доступу до вмісту чужих секретів.</summary>
    Administrator = 1
}
