using System.Security.Cryptography;
using System.Text;
using SecureVault.Identity.Domain.Entity;
using SecureVault.Identity.Domain.OutsourceContract;
using SecureVault.Identity.Domain.ValueObject;
using SecureVault.Vault.Application.Security;
using SecureVault.Vault.Domain.Entity;
using SecureVault.Vault.Domain.OutsourceContract;
using SecureVault.Vault.Domain.ValueObject;

namespace SecureVault.Vault.Tests.Fakes;

/// <summary>Керований серверний годинник.</summary>
public sealed class FakeClock(DateTime utcNow) : IClock
{
    public DateTime UtcNow { get; private set; } = utcNow;

    public void Advance(TimeSpan delta) => UtcNow = UtcNow.Add(delta);
}

/// <summary>Замінник перевіреного JWT-контексту. <c>null</c> — запит без токена.</summary>
public sealed class FakeCurrentUser : ICurrentUserContext
{
    public Guid? UserId { get; set; }
}

public sealed class InMemoryUsers : IUserRepository
{
    private readonly Dictionary<Guid, UserAccount> _accounts = new();

    public Task<UserAccount?> GetByUsernameAsync(UsernameVO username, CancellationToken ct = default)
        => Task.FromResult(_accounts.Values.FirstOrDefault(a => a.Username == username));

    public Task<UserAccount?> GetByIdAsync(UserIdVO id, CancellationToken ct = default)
        => Task.FromResult(_accounts.GetValueOrDefault(id.Value));

    public Task<bool> ExistsByUsernameAsync(UsernameVO username, CancellationToken ct = default)
        => Task.FromResult(_accounts.Values.Any(a => a.Username == username));

    public Task AddAsync(UserAccount account, CancellationToken ct = default)
    {
        _accounts[account.Id.Value] = account;
        return Task.CompletedTask;
    }

    public Task UpdateAsync(UserAccount account, CancellationToken ct = default) => AddAsync(account, ct);
}

public sealed class InMemorySecrets : ISecretRepository
{
    private readonly Dictionary<Guid, SecretItem> _items = new();

    public SecretItem? Find(Guid id) => _items.GetValueOrDefault(id);

    public Task<SecretItem?> GetByIdAsync(SecretIdVO id, CancellationToken ct = default)
        => Task.FromResult(_items.GetValueOrDefault(id.Value));

    public Task<IReadOnlyList<SecretItem>> ListByOwnerAsync(UserIdVO ownerId, CancellationToken ct = default)
        => Task.FromResult<IReadOnlyList<SecretItem>>(_items.Values.Where(s => s.OwnerId == ownerId).ToList());

    public Task<IReadOnlyList<SecretItem>> ListAllAsync(CancellationToken ct = default)
        => Task.FromResult<IReadOnlyList<SecretItem>>(_items.Values.ToList());

    public Task<int> CountByOwnerAsync(UserIdVO ownerId, CancellationToken ct = default)
        => Task.FromResult(_items.Values.Count(s => s.OwnerId == ownerId));

    public Task AddAsync(SecretItem secret, CancellationToken ct = default)
    {
        _items.Add(secret.Id.Value, secret);
        return Task.CompletedTask;
    }

    public Task UpdateAsync(SecretItem secret, CancellationToken ct = default)
    {
        _items[secret.Id.Value] = secret;
        return Task.CompletedTask;
    }

    public Task DeleteAsync(SecretIdVO id, CancellationToken ct = default)
    {
        _items.Remove(id.Value);
        return Task.CompletedTask;
    }
}

public sealed class InMemoryAudit : IVaultAuditLogRepository
{
    public List<AuditLog> Records { get; } = new();

    public AuditLog Last => Records[^1];

    public Task AppendAsync(AuditLog record, CancellationToken ct = default)
    {
        Records.Add(record);
        return Task.CompletedTask;
    }
}

/// <summary>
/// Тестовий дублер <see cref="ICryptoProvider"/> — НЕ справжня криптографія (project_policy, розд. 10).
/// Зворотний XOR + тег, прив'язаний до (SecretId, OwnerId): під іншим AAD не розшифровується.
/// </summary>
public sealed class FakeCrypto : ICryptoProvider
{
    private const byte Mask = 0x5A;

    /// <summary>Імітація перемикання <c>Crypto:ActiveKeyVersion</c>.</summary>
    public int ActiveKeyVersion { get; set; } = 1;

    public EncryptedDataVO Encrypt(byte[] plaintext, SecretIdVO secretId, UserIdVO ownerId)
        => new(plaintext.Select(b => (byte)(b ^ Mask)).ToArray(), new byte[12], Tag(secretId, ownerId),
            new byte[32], new byte[12], new byte[16], ActiveKeyVersion);

    public EncryptedDataVO RewrapDataKey(EncryptedDataVO data, SecretIdVO secretId)
        => new(data.Ciphertext, data.Nonce, data.Tag,
            RandomNumberGenerator.GetBytes(32), new byte[12], new byte[16], ActiveKeyVersion);

    public byte[] Decrypt(EncryptedDataVO data, SecretIdVO secretId, UserIdVO ownerId)
    {
        if (!data.Tag.AsSpan().SequenceEqual(Tag(secretId, ownerId)))
        {
            throw new CryptographicException("AAD mismatch.");
        }

        return data.Ciphertext.Select(b => (byte)(b ^ Mask)).ToArray();
    }

    private static byte[] Tag(SecretIdVO secretId, UserIdVO ownerId)
        => SHA256.HashData(Encoding.UTF8.GetBytes($"{secretId}|{ownerId}"))[..16];
}
