using SecureVault.Identity.Domain.Enum;
using SecureVault.Identity.Domain.ValueObject;
using SecureVault.Vault.Domain.Exception;

namespace SecureVault.Vault.Domain.Security;

/// <summary>
/// Суб'єкт, що виконує операцію: автентифікований обліковий запис (id + роль із серверного запису)
/// або системний суб'єкт <c>SYSTEM</c> (фонова задача прострочення). Формується лише з перевіреного
/// контексту автентифікації, ніколи з параметрів запиту (SP-7.3.2, T-22).
/// </summary>
/// <remarks>Invariants: іммутабельний; у користувача завжди є id та роль; у системного суб'єкта — немає.</remarks>
public sealed class ActorVO
{
    private ActorVO(UserIdVO? userId, UserRole? role, bool isSystem)
    {
        UserId = userId;
        Role = role;
        IsSystem = isSystem;
    }

    /// <summary>Системний суб'єкт. Недоступний через публічний API.</summary>
    public static ActorVO SystemActor { get; } = new(null, null, true);

    /// <summary>Ідентифікатор облікового запису; <c>null</c> для <see cref="SystemActor"/>.</summary>
    public UserIdVO? UserId { get; }

    /// <summary>Роль; <c>null</c> для <see cref="SystemActor"/>.</summary>
    public UserRole? Role { get; }

    /// <summary>Чи це системний суб'єкт.</summary>
    public bool IsSystem { get; }

    /// <summary>Ім'я суб'єкта для аудиту: id користувача або <c>SYSTEM</c> (SP-7.6.1).</summary>
    public string AuditName => IsSystem ? "SYSTEM" : UserId!.Value.ToString();

    /// <summary>Суб'єкт для автентифікованого облікового запису.</summary>
    public static ActorVO ForUser(UserIdVO userId, UserRole role) => new(userId, role, false);

    /// <summary>
    /// Перевірка ролі з урахуванням накопичення: Administrator має всі права User
    /// над <b>власними</b> секретами (access_control.md, 3.2).
    /// </summary>
    public bool IsInRole(UserRole required) =>
        !IsSystem && Role is { } role
                  && (role == required || (required == UserRole.User && role == UserRole.Administrator));

    /// <summary>Повернути id користувача або відмовити системному суб'єкту.</summary>
    /// <exception cref="AccessDeniedException">Суб'єкт — <c>SYSTEM</c>.</exception>
    public UserIdVO RequireUserId() => UserId ?? throw new AccessDeniedException();
}
