namespace SecureVault.Vault.Application.Command;

// Команди НАВМИСНО не містять OwnerId / Role / Status / CreatedAtUtc: власник — завжди
// автентифікований користувач, статус керується доменом (SP-7.1.2, T-10, T-22).

/// <summary>O1: створити секрет поточного користувача. <c>Value</c> обнуляється після шифрування (SP-7.4.5).</summary>
public sealed record StoreSecretAC(string Name, byte[] Value, DateTime? ExpiresAtUtc);

/// <summary>O4: замінити вміст власного секрету (<c>NewExpiresAtUtc = null</c> — залишити поточний строк).</summary>
public sealed record UpdateSecretPayloadAC(Guid SecretId, byte[] Value, DateTime? NewExpiresAtUtc);

/// <summary>O5: змінити або прибрати строк дії власного секрету.</summary>
public sealed record UpdateSecretExpirationAC(Guid SecretId, DateTime? NewExpiresAtUtc);

/// <summary>O6: перейменувати власний секрет.</summary>
public sealed record RenameSecretAC(Guid SecretId, string NewName);

/// <summary>O7: відкликати власний секрет.</summary>
public sealed record RevokeSecretAC(Guid SecretId);

/// <summary>O8: видалити власний секрет (записи аудиту зберігаються).</summary>
public sealed record DeleteSecretAC(Guid SecretId);

/// <summary>O10: системна команда фонової задачі. Через публічний API недоступна.</summary>
public sealed record MarkSecretsAsExpiredAC;

/// <summary>
/// Системна команда ротації: перешифрувати ключі даних усіх секретів, зашифрованих неактивною
/// версією майстер-ключа (crypto_strategy.md, розд. 5, крок 3). Через публічний API недоступна.
/// </summary>
public sealed record RewrapDataKeysAC;
