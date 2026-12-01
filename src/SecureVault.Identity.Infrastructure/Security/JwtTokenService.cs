using System.Collections.Concurrent;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;
using SecureVault.Identity.Domain.Entity;
using SecureVault.Identity.Domain.OutsourceContract;
using SecureVault.Identity.Domain.ValueObject;

namespace SecureVault.Identity.Infrastructure.Security;

/// <summary>
/// Видача access-токена (JWT RS256) та керування refresh-токенами.
/// Refresh-токени зберігаються лише у вигляді хешу (SP-7.2.3), одноразові
/// (ротація у <c>RefreshTokenUC</c>), з можливістю відкликання.
/// </summary>
public sealed class JwtTokenService(JwtKeyProvider keyProvider, JwtOptions options) : ITokenService
{
    // Хеш refresh-токена -> (власник, строк дії). У продакшні — таблиця БД.
    private readonly ConcurrentDictionary<string, (Guid UserId, DateTime ExpiresAtUtc)> _refreshTokens = new();

    /// <inheritdoc />
    public TokenPair Issue(UserAccount account)
    {
        var now = DateTime.UtcNow;
        var accessExpires = now.AddMinutes(options.AccessTokenMinutes);

        var claims = new[]
        {
            new Claim(JwtRegisteredClaimNames.Sub, account.Id.Value.ToString()),
            new Claim("username", account.Username.Value),
            new Claim(ClaimTypes.Role, account.Role.ToString()),
            new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("N"))
        };

        var jwt = new JwtSecurityToken(
            issuer: options.Issuer,
            audience: options.Audience,
            claims: claims,
            notBefore: now,
            expires: accessExpires,
            signingCredentials: keyProvider.SigningCredentials);

        string accessToken = new JwtSecurityTokenHandler().WriteToken(jwt);

        string refreshToken = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
        var refreshExpires = now.AddDays(options.RefreshTokenDays);
        _refreshTokens[HashToken(refreshToken)] = (account.Id.Value, refreshExpires);

        return new TokenPair(accessToken, accessExpires, refreshToken, refreshExpires);
    }

    /// <inheritdoc />
    public UserIdVO? ValidateRefreshToken(string refreshToken)
    {
        if (_refreshTokens.TryGetValue(HashToken(refreshToken), out var entry) &&
            entry.ExpiresAtUtc > DateTime.UtcNow)
        {
            return UserIdVO.From(entry.UserId);
        }

        return null;
    }

    /// <inheritdoc />
    public void Revoke(string refreshToken) => _refreshTokens.TryRemove(HashToken(refreshToken), out _);

    /// <inheritdoc />
    public void RevokeAllForUser(UserIdVO userId)
    {
        foreach (var pair in _refreshTokens.Where(x => x.Value.UserId == userId.Value).ToList())
        {
            _refreshTokens.TryRemove(pair.Key, out _);
        }
    }

    private static string HashToken(string token)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
}
