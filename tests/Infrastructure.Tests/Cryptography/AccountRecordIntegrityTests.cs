using SecureVault.Infrastructure.Cryptography.Integrity;
using SecureVault.Infrastructure.Exception;

namespace SecureVault.Infrastructure.Tests.Cryptography;

/// <summary>I-4: direct DB modification of an Identity account is detected (T-43, T-20).</summary>
public class AccountRecordIntegrityTests
{
    private readonly AccountRecordIntegrity _integrity = new(TestKeys.Provider());

    private readonly AccountRecordFields _lockedUser = new(
        Guid.NewGuid(),
        "kostia",
        "User",
        IsLocked: true,
        PasswordHash: "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA",
        TotpEnabled: true);

    [Fact]
    public void Verify_Passes_ForUnchangedAccount()
    {
        _integrity.Verify(_lockedUser, _integrity.Protect(_lockedUser));
    }

    public static TheoryData<string> Tamperings => new() { "role", "unlock", "password-hash", "disable-totp", "username" };

    [Theory]
    [MemberData(nameof(Tamperings))]
    public void Verify_Fails_WhenAccountChangedInDb(string tampering)
    {
        MacTag tag = _integrity.Protect(_lockedUser);
        AccountRecordFields tampered = tampering switch
        {
            "role" => _lockedUser with { Role = "Administrator" },
            "unlock" => _lockedUser with { IsLocked = false },
            "password-hash" => _lockedUser with { PasswordHash = "$argon2id$v=19$m=65536,t=3,p=1$YXR0$a25vd24" },
            "disable-totp" => _lockedUser with { TotpEnabled = false },
            _ => _lockedUser with { Username = "admin" },
        };

        var ex = Assert.Throws<IntegrityViolationException>(() => _integrity.Verify(tampered, tag));
        Assert.Equal(IntegritySubject.AccountRecord, ex.Subject);
    }

    [Fact]
    public void AccountAndSecretMacs_UseSeparateKeys()
    {
        // Same provider, different HKDF purposes: a MAC of one kind is never valid for another.
        var provider = TestKeys.Provider();
        var account = new AccountRecordIntegrity(provider);
        var secret = new SecretRecordIntegrity(provider);
        var secretFields = new SecretRecordFields(Guid.NewGuid(), Guid.NewGuid(), "ACTIVE", null, 1);

        Assert.NotEqual(account.Protect(_lockedUser).Mac, secret.Protect(secretFields).Mac);
    }
}
