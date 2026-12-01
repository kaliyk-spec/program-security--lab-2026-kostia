using SecureVault.Identity.Application.Command;
using SecureVault.Identity.Application.Contract;
using SecureVault.Identity.Application.Dto;
using SecureVault.Identity.Application.Security;
using SecureVault.Identity.Domain.Entity;
using SecureVault.Identity.Domain.Exception;
using SecureVault.Identity.Domain.OutsourceContract;
using SecureVault.Identity.Domain.ValueObject;

namespace SecureVault.Identity.Application.UseCase;

/// <summary>Реєстрація нового користувача (п.17: створення облікового запису).</summary>
public sealed class RegisterUserUC(
    IUserRepository repository,
    IPasswordHasher passwordHasher,
    IAuthAuditLogger audit)
{
    /// <exception cref="InvalidUsernameException">Невірний формат логіна.</exception>
    /// <exception cref="WeakPasswordException">Пароль не відповідає політиці.</exception>
    /// <exception cref="UsernameAlreadyExistsException">Логін зайнятий.</exception>
    public async Task<UserProfileDTO> ExecuteAsync(RegisterUserAC command, CancellationToken ct = default)
    {
        var username = UsernameVO.Create(command.Username);

        if (!PasswordPolicy.IsAcceptable(command.Password, out var reason))
        {
            throw new WeakPasswordException(reason);
        }

        if (await repository.ExistsByUsernameAsync(username, ct))
        {
            throw new UsernameAlreadyExistsException();
        }

        var passwordHash = PasswordHashVO.FromHash(passwordHasher.Hash(command.Password));
        var account = UserAccount.Register(username, passwordHash);

        await repository.AddAsync(account, ct);
        audit.UserRegistered(account.Id.Value);

        return UserProfileDTO.From(account);
    }
}
