using SecureVault.Identity.Domain.Entity;

namespace SecureVault.Identity.Application.Dto;

/// <summary>Публічний профіль користувача (без автентифікаційних даних).</summary>
public sealed record UserProfileDTO(Guid Id, string Username, string Role)
{
    public static UserProfileDTO From(UserAccount a) => new(a.Id.Value, a.Username.Value, a.Role.ToString());
}

/// <summary>Результат автентифікації: токени сеансу та строки їх дії.</summary>
public sealed record AuthResultDTO(
    string AccessToken,
    DateTime AccessExpiresAtUtc,
    string RefreshToken,
    DateTime RefreshExpiresAtUtc);
