using System.Security.Cryptography;
using SecureVault.Infrastructure.Cryptography;

namespace SecureVault.Infrastructure.Tests.Cryptography;

/// <summary>Builds key stores from random dev keys with matching KCVs (no real environment variables).</summary>
internal static class TestKeys
{
    public static Dictionary<string, string?> RandomVariables(params int[] versions) =>
        versions.ToDictionary(
            v => $"{EnvironmentMasterKeyStore.VariablePrefix}{v}",
            v => (string?)Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));

    public static Dictionary<int, string> KcvFor(Dictionary<string, string?> variables, params int[] versions) =>
        versions.ToDictionary(
            v => v,
            v => Convert.ToBase64String(KeyCheckValue.Compute(
                Convert.FromBase64String(variables[$"{EnvironmentMasterKeyStore.VariablePrefix}{v}"]!), v)));

    public static EnvironmentMasterKeyStore Store(Dictionary<string, string?> variables, int active, params int[] versions) =>
        new(active, KcvFor(variables, versions), name => variables.GetValueOrDefault(name));

    public static IIntegrityKeyProvider Provider(int active = 1, params int[] versions)
    {
        int[] all = versions.Length == 0 ? new[] { active } : versions;
        Dictionary<string, string?> variables = RandomVariables(all);
        return new HkdfIntegrityKeyProvider(Store(variables, active, all));
    }

    public static byte[] Flip(byte[] source, int index = 0)
    {
        byte[] copy = (byte[])source.Clone();
        copy[index] ^= 0x01;
        return copy;
    }
}
