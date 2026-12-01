using System.Security.Cryptography;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using SecureVault.Identity.Application.Contract;
using SecureVault.Identity.Application.UseCase;
using SecureVault.Identity.Domain.OutsourceContract;
using SecureVault.Identity.Infrastructure.Audit;
using SecureVault.Identity.Infrastructure.Cryptography;
using SecureVault.Identity.Infrastructure.Persistence;
using SecureVault.Identity.Infrastructure.Security;

namespace SecureVault.Identity.Infrastructure.DependencyInjection;

/// <summary>Реєстрація реалізацій та сценаріїв модуля Identity у DI-контейнері.</summary>
public static class IdentityInfrastructureModule
{
    /// <param name="services">Колекція сервісів DI-контейнера.</param>
    /// <param name="configuration">Конфігурація застосунку (джерело майстер-ключа).</param>
    /// <param name="keyProvider">Спільний провайдер ключа JWT (використовується і для перевірки у Presentation).</param>
    /// <param name="jwtOptions">Налаштування токенів.</param>
    public static IServiceCollection AddIdentityInfrastructure(
        this IServiceCollection services,
        IConfiguration configuration,
        JwtKeyProvider keyProvider,
        JwtOptions jwtOptions)
    {
        services.AddSingleton(keyProvider);
        services.AddSingleton(jwtOptions);

        byte[] masterKey = LoadMasterKey(configuration);
        services.AddSingleton<ISecretProtector>(new AesSecretProtector(masterKey));

        // Контракти домену -> реалізації інфраструктури
        services.AddSingleton<IPasswordHasher, Argon2idPasswordHasher>();
        services.AddSingleton<ITotpVerifier, TotpVerifier>();
        services.AddSingleton<IUserRepository, InMemoryUserRepository>();
        services.AddSingleton<ITokenService, JwtTokenService>();
        services.AddSingleton<IAuthAuditLogger, ConsoleAuthAuditLogger>();

        // Сценарії (Use Cases)
        services.AddScoped<RegisterUserUC>();
        services.AddScoped<LoginUC>();
        services.AddScoped<RefreshTokenUC>();
        services.AddScoped<LogoutUC>();
        services.AddScoped<EnableMfaUC>();
        services.AddScoped<LockAccountUC>();

        return services;
    }

    private static byte[] LoadMasterKey(IConfiguration configuration)
    {
        var configured = configuration["SecureVault:MasterKey"];
        if (!string.IsNullOrWhiteSpace(configured))
        {
            byte[] key = Convert.FromBase64String(configured);
            if (key.Length == 32)
            {
                return key;
            }
        }

        // Демонстраційний запасний ключ: випадковий на час роботи процесу.
        // У продакшні майстер-ключ береться зі сховища ключів (SP-6.3).
        return RandomNumberGenerator.GetBytes(32);
    }
}
