using SecureVault.Infrastructure.Exception;
using SecureVault.Infrastructure.Exception.Registry;

namespace SecureVault.Infrastructure.Cryptography;

/// <summary>
/// Dev/test master key store: reads <c>SVS_MASTER_KEY_V{N}</c> (Base64, 32 bytes) and verifies every
/// allowed version against its configured KCV at construction. Any failure aborts startup (SP-7.4.6).
/// </summary>
public sealed class EnvironmentMasterKeyStore : IMasterKeyStore
{
    /// <summary>Environment variable name prefix.</summary>
    public const string VariablePrefix = "SVS_MASTER_KEY_V";

    private readonly Dictionary<int, byte[]> _keys = new();

    /// <summary>Loads and verifies all allowed key versions.</summary>
    /// <param name="activeKeyVersion">Value of <c>Crypto:ActiveKeyVersion</c>.</param>
    /// <param name="keyCheckValues">Map version → Base64 KCV from <c>Crypto:KeyCheckValues</c>; defines allowed versions.</param>
    /// <param name="readVariable">Variable reader (injected for tests); defaults to process environment.</param>
    /// <exception cref="MasterKeyException">Key missing, malformed, or KCV mismatch.</exception>
    public EnvironmentMasterKeyStore(
        int activeKeyVersion,
        IReadOnlyDictionary<int, string> keyCheckValues,
        Func<string, string?>? readVariable = null)
    {
        ArgumentNullException.ThrowIfNull(keyCheckValues);
        readVariable ??= Environment.GetEnvironmentVariable;

        if (!keyCheckValues.ContainsKey(activeKeyVersion))
        {
            throw new MasterKeyException(InfrastructureExceptionRegistry.MasterKeyNotFound, activeKeyVersion);
        }

        foreach ((int version, string kcvBase64) in keyCheckValues)
        {
            byte[] key = Decode(readVariable($"{VariablePrefix}{version}"), version);
            byte[] expectedKcv = DecodeKcv(kcvBase64, version);
            if (!KeyCheckValue.Matches(key, version, expectedKcv))
            {
                throw new MasterKeyException(InfrastructureExceptionRegistry.MasterKeyCheckMismatch, version);
            }

            _keys[version] = key;
        }

        ActiveKeyVersion = activeKeyVersion;
    }

    /// <inheritdoc />
    public int ActiveKeyVersion { get; }

    /// <inheritdoc />
    public ReadOnlySpan<byte> GetMasterKey(int keyVersion) =>
        _keys.TryGetValue(keyVersion, out byte[]? key)
            ? key
            : throw new MasterKeyException(InfrastructureExceptionRegistry.MasterKeyNotFound, keyVersion);

    private static byte[] Decode(string? base64, int version)
    {
        if (string.IsNullOrWhiteSpace(base64))
        {
            throw new MasterKeyException(InfrastructureExceptionRegistry.MasterKeyNotFound, version);
        }

        byte[] key = TryFromBase64(base64)
            ?? throw new MasterKeyException(InfrastructureExceptionRegistry.MasterKeyInvalid, version);
        return key.Length == Integrity.IntegrityKeyDerivation.KeySizeBytes
            ? key
            : throw new MasterKeyException(InfrastructureExceptionRegistry.MasterKeyInvalid, version);
    }

    private static byte[] DecodeKcv(string base64, int version) =>
        TryFromBase64(base64) is { Length: KeyCheckValue.SizeBytes } kcv
            ? kcv
            : throw new MasterKeyException(InfrastructureExceptionRegistry.MasterKeyCheckMismatch, version);

    private static byte[]? TryFromBase64(string value)
    {
        byte[] buffer = new byte[value.Length];
        return Convert.TryFromBase64String(value, buffer, out int written) ? buffer[..written] : null;
    }
}
