using SecureVault.Vault.Application.Command;
using SecureVault.Vault.Application.Query;
using SecureVault.Vault.Domain.Enum;
using SecureVault.Vault.Domain.Exception;
using SecureVault.Vault.Domain.Exception.Registry;
using SecureVault.Vault.Domain.ValueObject;
using Xunit;
using static SecureVault.Vault.Tests.VaultTestHost;

namespace SecureVault.Vault.Tests.Application;

/// <summary>Ротація майстер-ключа (crypto_strategy.md, розд. 5; SP-6.5): <c>RewrapDataKeysUC</c>.</summary>
public sealed class KeyRotationTests
{
    private readonly VaultTestHost _host = new();

    [Fact]
    public async Task Rotation_RewrapsOnlyOldVersion_AndSecretStillReadable()
    {
        var oldId = await _host.StoreAsAsync(_host.Alice, "old-secret", "v1-value");
        _host.Crypto.ActiveKeyVersion = 2;                       // крок 2: перемкнули активну версію
        var newId = await _host.StoreAsAsync(_host.Alice, "new-secret", "v2-value");

        int rotated = await _host.RotateJob.ExecuteAsync(new RewrapDataKeysAC());

        Assert.Equal(1, rotated);
        Assert.Equal(2, _host.Secrets.Find(oldId)!.EncryptedPayload.KeyVersion);
        Assert.Equal(2, _host.Secrets.Find(newId)!.EncryptedPayload.KeyVersion);
        Assert.Equal(AuditAction.KeyRotated, _host.Audit.Last.Action);
        Assert.Equal("SYSTEM", _host.Audit.Last.Actor);

        using var content = await _host.As(_host.Alice).Get.ExecuteAsync(new GetSecretAQ(oldId));
        Assert.Equal("v1-value", Text(content.Value));
    }

    [Fact]
    public async Task Rotation_KeepsPayloadCiphertext_AndStatus()
    {
        var id = await _host.StoreAsAsync(_host.Alice, "revoked-one", "value");
        await _host.As(_host.Alice).Revoke.ExecuteAsync(new RevokeSecretAC(id));
        var before = _host.Secrets.Find(id)!.EncryptedPayload;
        _host.Crypto.ActiveKeyVersion = 2;

        await _host.RotateJob.ExecuteAsync(new RewrapDataKeysAC());

        var secret = _host.Secrets.Find(id)!;
        Assert.True(before.HasSamePayloadAs(secret.EncryptedPayload));
        Assert.Equal(SecretStatus.Revoked, secret.Status);             // відкликаний теж перешифровується
    }

    [Fact]
    public async Task Rotation_IsIdempotent()
    {
        await _host.StoreAsAsync(_host.Alice, "secret-a", "value");
        _host.Crypto.ActiveKeyVersion = 2;

        Assert.Equal(1, await _host.RotateJob.ExecuteAsync(new RewrapDataKeysAC()));
        Assert.Equal(0, await _host.RotateJob.ExecuteAsync(new RewrapDataKeysAC()));
    }

    [Fact]
    public async Task RotateDataKey_RejectsChangedPayloadCiphertext()
    {
        var id = await _host.StoreAsAsync(_host.Alice, "secret-b", "value");
        var secret = _host.Secrets.Find(id)!;
        var current = secret.EncryptedPayload;
        var forged = new EncryptedDataVO(new byte[] { 1, 2, 3 }, current.Nonce, current.Tag,
            current.WrappedDek, current.DekNonce, current.DekTag, 2);

        var ex = Assert.Throws<InvalidSecretDataException>(() => secret.RotateDataKey(forged));
        Assert.Equal(VaultExceptionRegistry.InvalidEncryptedData, ex.Code);
    }
}
