using System.Collections.Concurrent;
using SecureVault.Identity.Domain.Entity;
using SecureVault.Identity.Domain.OutsourceContract;
using SecureVault.Identity.Domain.ValueObject;

namespace SecureVault.Identity.Infrastructure.Persistence;

/// <summary>
/// Репозиторій користувачів у пам'яті для демонстрації. Реалізує той самий
/// контракт <see cref="IUserRepository"/>, що й майбутня EF Core-реалізація,
/// тож заміна сховища не впливає на Application/Domain.
/// </summary>
public sealed class InMemoryUserRepository : IUserRepository
{
    private readonly ConcurrentDictionary<Guid, UserAccount> _accounts = new();

    public Task AddAsync(UserAccount account, CancellationToken ct = default)
    {
        _accounts[account.Id.Value] = account;
        return Task.CompletedTask;
    }

    public Task UpdateAsync(UserAccount account, CancellationToken ct = default)
    {
        _accounts[account.Id.Value] = account;
        return Task.CompletedTask;
    }

    public Task<UserAccount?> GetByIdAsync(UserIdVO id, CancellationToken ct = default)
        => Task.FromResult(_accounts.GetValueOrDefault(id.Value));

    public Task<UserAccount?> GetByUsernameAsync(UsernameVO username, CancellationToken ct = default)
        => Task.FromResult(_accounts.Values.FirstOrDefault(a => a.Username == username));

    public Task<bool> ExistsByUsernameAsync(UsernameVO username, CancellationToken ct = default)
        => Task.FromResult(_accounts.Values.Any(a => a.Username == username));
}
