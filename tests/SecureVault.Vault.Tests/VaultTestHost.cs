using System.Text;
using SecureVault.Identity.Domain.Entity;
using SecureVault.Identity.Domain.Enum;
using SecureVault.Identity.Domain.ValueObject;
using SecureVault.Vault.Application.Command;
using SecureVault.Vault.Application.Dto;
using SecureVault.Vault.Application.Security;
using SecureVault.Vault.Application.UseCase;
using SecureVault.Vault.Tests.Fakes;

namespace SecureVault.Vault.Tests;

/// <summary>
/// Складання сценаріїв: сховища в пам'яті, фіксований годинник і набір суб'єктів.
/// Сценарії викликаються НАПРЯМУ — це ті самі точки входу, які викликав би будь-який транспорт
/// (Web API, CLI), тож відмова тут означає відмову незалежно від способу виклику операції.
/// </summary>
public sealed class VaultTestHost
{
    public static readonly DateTime Now = new(2026, 11, 6, 12, 0, 0, DateTimeKind.Utc);

    public VaultTestHost(int quota = 10)
    {
        Limits = new VaultLimits(quota);
        Alice = Add("alice", UserRole.User, AccountStatus.Active);
        Bob = Add("bob", UserRole.User, AccountStatus.Active);
        Admin = Add("admin", UserRole.Administrator, AccountStatus.Active);
        Mallory = Add("mallory", UserRole.User, AccountStatus.Locked);
    }

    public FakeClock Clock { get; } = new(Now);
    public InMemorySecrets Secrets { get; } = new();
    public InMemoryAudit Audit { get; } = new();
    public InMemoryUsers Users { get; } = new();
    public FakeCurrentUser Current { get; } = new();
    public FakeCrypto Crypto { get; } = new();
    public VaultLimits Limits { get; }

    public UserAccount Alice { get; }
    public UserAccount Bob { get; }
    public UserAccount Admin { get; }

    /// <summary>Заблокований користувач, у якого ще є чинний access-токен.</summary>
    public UserAccount Mallory { get; }

    private AccessGuard Guard => new(Current, Users);

    /// <summary>Задати суб'єкта наступних викликів; <c>null</c> — запит без токена.</summary>
    public VaultTestHost As(UserAccount? account)
    {
        Current.UserId = account?.Id.Value;
        return this;
    }

    public StoreSecretUC Store => new(Guard, Audit, Clock, Secrets, Crypto, Limits);
    public GetSecretUC Get => new(Guard, Audit, Clock, Secrets, Crypto);
    public ListSecretsMetadataUC ListOwn => new(Guard, Audit, Clock, Secrets);
    public ListAllSecretsMetadataUC ListAll => new(Guard, Audit, Clock, Secrets);
    public UpdateSecretPayloadUC UpdatePayload => new(Guard, Audit, Clock, Secrets, Crypto);
    public UpdateSecretExpirationUC UpdateExpiration => new(Guard, Audit, Clock, Secrets);
    public RenameSecretUC Rename => new(Guard, Audit, Clock, Secrets);
    public RevokeSecretUC Revoke => new(Guard, Audit, Clock, Secrets);
    public DeleteSecretUC Delete => new(Guard, Audit, Clock, Secrets);
    public MarkSecretsAsExpiredUC ExpireJob => new(Secrets, Audit, Clock);
    public RewrapDataKeysUC RotateJob => new(Secrets, Audit, Clock, Crypto);

    public static byte[] Bytes(string text) => Encoding.UTF8.GetBytes(text);

    public static string Text(byte[] bytes) => Encoding.UTF8.GetString(bytes);

    /// <summary>Створити секрет від імені <paramref name="owner"/> і повернути його id.</summary>
    public Task<Guid> StoreAsAsync(UserAccount owner, string name, string value, DateTime? expiresAtUtc = null)
    {
        As(owner);
        return Store.ExecuteAsync(new StoreSecretAC(name, Bytes(value), expiresAtUtc));
    }

    private UserAccount Add(string username, UserRole role, AccountStatus status)
    {
        var account = UserAccount.Restore(UserIdVO.New(), UsernameVO.Create(username),
            PasswordHashVO.FromHash("argon2id-test-hash"), role, status, false, null, Now);
        Users.AddAsync(account).GetAwaiter().GetResult();
        return account;
    }
}
