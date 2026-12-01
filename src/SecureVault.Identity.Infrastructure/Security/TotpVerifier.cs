using OtpNet;
using SecureVault.Identity.Domain.OutsourceContract;

namespace SecureVault.Identity.Infrastructure.Security;

/// <summary>Реалізація TOTP (RFC 6238) на бібліотеці Otp.NET.</summary>
public sealed class TotpVerifier : ITotpVerifier
{
    /// <inheritdoc />
    public string GenerateSecret() => Base32Encoding.ToString(KeyGeneration.GenerateRandomKey(20));

    /// <inheritdoc />
    public bool Verify(string secretBase32, string code)
    {
        try
        {
            var totp = new Totp(Base32Encoding.ToBytes(secretBase32));
            return totp.VerifyTotp(code, out _, new VerificationWindow(previous: 1, future: 1));
        }
        catch
        {
            return false;
        }
    }
}
