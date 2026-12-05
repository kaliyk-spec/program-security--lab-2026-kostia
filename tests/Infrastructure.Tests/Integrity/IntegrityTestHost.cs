using System.Text;
using SecureVault.Identity.Domain.Entity;
using SecureVault.Identity.Domain.Enum;
using SecureVault.Identity.Domain.ValueObject;
using SecureVault.Infrastructure.Cryptography;
using SecureVault.Infrastructure.Cryptography.Integrity;
using SecureVault.Infrastructure.Persistence;
using SecureVault.Infrastructure.Tests.Cryptography;
using SecureVault.Vault.Application.Command;
using SecureVault.Vault.Application.Dto;
using SecureVault.Vault.Application.Query;
using SecureVault.Vault.Application.Security;
using SecureVault.Vault.Application.UseCase;
using SecureVault.Vault.Domain.OutsourceContract;

namespace SecureVault.Infrastructure.Tests.Integrity;

/// <summary>
/// Real composition for integrity scenarios: AES-256-GCM (I-1), HMAC records (I-2, I-4) and the HMAC audit chain (I-3)
/// over in-memory tables, driven through the real Vault use cases. Tests act as threat actor A5 by editing
/// <see cref="SecretTable"/>, <see cref="AccountTable"/> and <see cref="AuditTable"/> directly.
/// </summary>
internal sealed class IntegrityTestHost
{
    public static readonly DateTime Now = new(2026, 12, 2, 12, 0, 0, DateTimeKind.Utc);

    public IntegrityTestHost()
    {
        IIntegrityKeyProvider keys = TestKeys.Provider();
        Crypto = new VaultCryptoProvider(keys);
        Secrets = new IntegrityProtectedSecretRepository(SecretTable, new SecretRecordIntegrity(keys));
        Audit = new HmacChainedAuditLogRepository(AuditTable, new AuditChainIntegrity(keys));
        Users = new IntegrityProtectedUserRepository(AccountTable, new AccountRecordIntegrity(keys));

        Alice = AddUser("alice");
        Bob = AddUser("bob");
    }

    public SecretTable SecretTable { get; } = new();
    public AuditTable AuditTable { get; } = new();
    public AccountTable AccountTable { get; } = new();

    public VaultCryptoProvider Crypto { get; }
    public IntegrityProtectedSecretRepository Secrets { get; }
    public HmacChainedAuditLogRepository Audit { get; }
    public IntegrityProtectedUserRepository Users { get; }
    public FixedClock Clock { get; } = new(Now);
    public CurrentUser Current { get; } = new();

    public UserAccount Alice { get; }
    public UserAccount Bob { get; }

    private AccessGuard Guard => new(Current, Users);

    public StoreSecretUC Store => new(Guard, Audit, Clock, Secrets, Crypto, new VaultLimits(10));
    public GetSecretUC Get => new(Guard, Audit, Clock, Secrets, Crypto);
    public RevokeSecretUC Revoke => new(Guard, Audit, Clock, Secrets);

    /// <summary>Last audit record as stored.</summary>
    public AuditEntryFields LastAudit => AuditTable.Rows[^1].Entry;

    public IntegrityTestHost As(UserAccount account)
    {
        Current.UserId = account.Id.Value;
        return this;
    }

    public Task<Guid> StoreAsync(UserAccount owner, string value, DateTime? expiresAtUtc = null)
        => As(owner).Store.ExecuteAsync(new StoreSecretAC("db-password", Encoding.UTF8.GetBytes(value), expiresAtUtc));

    public async Task<string> ReadAsync(UserAccount reader, Guid secretId)
    {
        using SecretContentDTO content = await As(reader).Get.ExecuteAsync(new GetSecretAQ(secretId));
        return Encoding.UTF8.GetString(content.Value);
    }

    /// <summary>A5: overwrite a stored secret row, bypassing the application.</summary>
    public void TamperSecret(Guid secretId, Func<SecretRow, SecretRow> change)
        => SecretTable.Rows[secretId] = change(SecretTable.Rows[secretId]);

    /// <summary>A5: overwrite a stored account row, bypassing the application.</summary>
    public void TamperAccount(UserAccount account, Func<AccountRow, AccountRow> change)
        => AccountTable.Rows[account.Id.Value] = change(AccountTable.Rows[account.Id.Value]);

    private UserAccount AddUser(string username)
    {
        var account = UserAccount.Restore(
            UserIdVO.New(),
            UsernameVO.Create(username),
            PasswordHashVO.FromHash("$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHQ$aGFzaGhhc2g"),
            UserRole.User,
            AccountStatus.Active,
            mfaEnabled: true,
            encryptedTotpSecret: "protected-totp",
            Now);
        Users.AddAsync(account).GetAwaiter().GetResult();
        return account;
    }
}

internal sealed class FixedClock(DateTime utcNow) : IClock
{
    public DateTime UtcNow { get; } = utcNow;
}

internal sealed class CurrentUser : ICurrentUserContext
{
    public Guid? UserId { get; set; }
}
