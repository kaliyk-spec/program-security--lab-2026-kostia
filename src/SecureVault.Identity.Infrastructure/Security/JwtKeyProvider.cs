using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;

namespace SecureVault.Identity.Infrastructure.Security;

/// <summary>
/// Тримає асиметричний ключ підпису JWT (RS256, SP-7.2.2). Один екземпляр
/// використовується і для підпису (TokenService), і для перевірки (JwtBearer).
/// </summary>
/// <remarks>
/// Для демонстрації ключ генерується під час запуску; у продакшні він
/// завантажується зі сховища ключів (SP-6.3). Після перезапуску раніше видані
/// токени стають недійсними — прийнятно для навчального стенду.
/// </remarks>
public sealed class JwtKeyProvider : IDisposable
{
    private readonly RSA _rsa;

    public RsaSecurityKey SecurityKey { get; }

    public SigningCredentials SigningCredentials { get; }

    public JwtKeyProvider()
    {
        _rsa = RSA.Create(2048);
        SecurityKey = new RsaSecurityKey(_rsa) { KeyId = Guid.NewGuid().ToString("N") };
        SigningCredentials = new SigningCredentials(SecurityKey, SecurityAlgorithms.RsaSha256);
    }

    public void Dispose() => _rsa.Dispose();
}
