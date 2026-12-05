using System.Security.Cryptography;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using SecureVault.Identity.Application.Contract;
using SecureVault.Identity.Application.UseCase;
using SecureVault.Identity.Domain.OutsourceContract;
using SecureVault.Identity.Infrastructure.Audit;
using SecureVault.Identity.Infrastructure.Cryptography;
using SecureVault.Identity.Infrastructure.Security;
using SecureVault.Infrastructure.Cryptography;
using SecureVault.Infrastructure.Cryptography.Integrity;
using SecureVault.Infrastructure.Licensing;
using SecureVault.Infrastructure.Persistence;
using SecureVault.Infrastructure.Security;

namespace SecureVault.Identity.Infrastructure.DependencyInjection;

/// <summary>Реєстрація реалізацій та сценаріїв модуля Identity у DI-контейнері.</summary>
public static class IdentityInfrastructureModule
{
    /// <summary>Версія майстер-ключа Identity (одна, доки не впроваджено ротацію для цього модуля).</summary>
    private const int MasterKeyVersion = 1;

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
        // Протидія РЕ (anti_tamper_strategy.md AT-3, AT-4): виявлення відладчика та звіряння образу збірки
        // з еталоном релізу. Вимкнено за замовчуванням, тому dev/test не зачіпаються; вмикається в продакшні.
        EnforceAntiTamper(configuration);

        services.AddSingleton(keyProvider);
        services.AddSingleton(jwtOptions);

        byte[] masterKey = LoadMasterKey(configuration);
        services.AddSingleton<ISecretProtector>(new AesSecretProtector(masterKey));

        // I-4 (integrity_strategy.md): HMAC запису облікового запису; ключ — HKDF(masterKey, "SVS.Identity.AccountMac.v1"),
        // у сховищі даних не зберігається. Перевірка при кожному завантаженні; підробка -> SVS.INF.10.
        var integrityKeys = new HkdfIntegrityKeyProvider(new StaticMasterKeyStore(MasterKeyVersion, masterKey));
        CryptographicOperations.ZeroMemory(masterKey); // копії живуть лише у StaticMasterKeyStore та похідних ключах
        var accounts = new AccountTable();
        services.AddSingleton<IUserRepository>(
            new IntegrityProtectedUserRepository(accounts, new AccountRecordIntegrity(integrityKeys)));

        // Ліцензування (licensing_strategy.md): підписана ліцензія перевіряється при старті;
        // змінена / чужа ліцензія -> застосунок не стартує. Ліміт місць перевіряється при реєстрації.
        services.AddSingleton(LoadLicense(configuration));
        services.AddSingleton<IUserSeatCounter>(new AccountTableSeatCounter(accounts));
        services.AddSingleton<LicenseGuard>();

        // Контракти домену -> реалізації інфраструктури
        services.AddSingleton<IPasswordHasher, Argon2idPasswordHasher>();
        services.AddSingleton<ITotpVerifier, TotpVerifier>();
        services.AddSingleton<ITokenService, JwtTokenService>();
        services.AddSingleton<IAuthAuditLogger, ConsoleAuthAuditLogger>();

        // Сценарії (Use Cases)
        services.AddScoped<RegisterUserUC>();
        services.AddScoped<LoginUC>();
        services.AddScoped<RefreshTokenUC>();
        services.AddScoped<LogoutUC>();
        services.AddScoped<EnableMfaUC>();
        services.AddScoped<LockAccountUC>();
        services.AddScoped<UnlockAccountUC>();

        return services;
    }

    /// <summary>
    /// Застосовує механізми протидії РЕ з конфігурації <c>Security:AntiTamper</c>: <c>Enabled</c> (увімкнення,
    /// типово false), <c>DetectDebugger</c> (виявлення відладчика, типово true), <c>ExpectedImageDigest</c>
    /// (очікуваний SHA-256 образу збірки у hex; у продакшні — з підписаного маніфесту релізу, I-8).
    /// </summary>
    private static void EnforceAntiTamper(IConfiguration configuration)
    {
        IConfigurationSection section = configuration.GetSection("Security:AntiTamper");
        var options = new AntiTamperOptions
        {
            Enabled = bool.TryParse(section["Enabled"], out bool enabled) && enabled,
            DetectDebugger = !bool.TryParse(section["DetectDebugger"], out bool detect) || detect,
            ExpectedImageDigestHex = section["ExpectedImageDigest"],
        };

        AntiTamperGuard.Enforce(options);
    }

    /// <summary>
    /// Ліцензія з конфігурації: <c>Licensing:LicensePath</c> (порожньо — Community), <c>Licensing:SignaturePath</c>
    /// (порожньо — <c>license.sig</c> поруч), <c>Licensing:InstallationId</c> (GUID інсталяції, не секрет).
    /// Перевірка — вбудованим відкритим ключем <see cref="TrustedKeys.LicensePublicKeyPem"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">InstallationId не є GUID.</exception>
    private static LicenseProvider LoadLicense(IConfiguration configuration)
    {
        Guid? installationId = null;
        var configuredInstallation = configuration["Licensing:InstallationId"];
        if (!string.IsNullOrWhiteSpace(configuredInstallation))
        {
            if (!Guid.TryParse(configuredInstallation, out var parsed))
            {
                throw new InvalidOperationException("Licensing:InstallationId має бути GUID.");
            }

            installationId = parsed;
        }

        using var licenseKey = new RsaPssSignatureVerifier(TrustedKeys.LicensePublicKeyPem);
        return LicenseProvider.Load(
            configuration["Licensing:LicensePath"],
            configuration["Licensing:SignaturePath"],
            installationId,
            new SignedLicenseVerifier(licenseKey),
            TimeProvider.System);
    }

    /// <summary>
    /// Майстер-ключ із конфігурації середовища: змінна <c>SecureVault__MasterKey</c> (Base64, 32 байти).
    /// Немає ключа або він некоректний — застосунок не стартує; резервний «тимчасовий» ключ
    /// не використовується (SP-7.4.6, T-32).
    /// </summary>
    /// <exception cref="InvalidOperationException">Ключ відсутній або не 256 біт.</exception>
    private static byte[] LoadMasterKey(IConfiguration configuration)
    {
        var configured = configuration["SecureVault:MasterKey"];
        if (string.IsNullOrWhiteSpace(configured))
        {
            throw new InvalidOperationException(
                "Майстер-ключ не задано: встановіть змінну середовища SecureVault__MasterKey (Base64, 32 байти).");
        }

        byte[] key = new byte[configured.Length];
        if (!Convert.TryFromBase64String(configured, key, out int written) || written != 32)
        {
            CryptographicOperations.ZeroMemory(key);
            throw new InvalidOperationException("Майстер-ключ має бути Base64 рівно 32 байт.");
        }

        return key[..written];
    }
}
