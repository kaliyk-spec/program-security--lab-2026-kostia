using SecureVault.Infrastructure.Cryptography.Integrity;

namespace SecureVault.Infrastructure.Tests.Cryptography;

/// <summary>I-5: only SHA-256 of refresh tokens is stored; any change of token or hash is rejected.</summary>
public class RefreshTokenHasherTests
{
    [Fact]
    public void Matches_OriginalToken()
    {
        string token = RefreshTokenHasher.GenerateToken();

        Assert.Equal(64, token.Length);
        Assert.True(RefreshTokenHasher.Matches(token, RefreshTokenHasher.Hash(token)));
    }

    [Fact]
    public void Rejects_ModifiedTokenOrHash()
    {
        string token = RefreshTokenHasher.GenerateToken();
        byte[] hash = RefreshTokenHasher.Hash(token);
        string modified = (token[0] == 'A' ? "B" : "A") + token[1..];

        Assert.False(RefreshTokenHasher.Matches(modified, hash));
        Assert.False(RefreshTokenHasher.Matches(token, TestKeys.Flip(hash)));
        Assert.False(RefreshTokenHasher.Matches(token, hash[..16]));
    }
}
