using SecureVault.Infrastructure.Licensing;

namespace SecureVault.Infrastructure.Persistence;

/// <summary>Counts license seats as rows of the <c>Accounts</c> table (locked accounts keep their seat).</summary>
public sealed class AccountTableSeatCounter : IUserSeatCounter
{
    private readonly AccountTable _table;

    /// <summary>Creates the counter.</summary>
    /// <param name="table">Accounts table shared with the user repository.</param>
    public AccountTableSeatCounter(AccountTable table)
    {
        ArgumentNullException.ThrowIfNull(table);
        _table = table;
    }

    /// <inheritdoc />
    public Task<int> CountAsync(CancellationToken ct = default) => Task.FromResult(_table.Rows.Count);
}
