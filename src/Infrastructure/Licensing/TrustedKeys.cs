using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using SecureVault.Infrastructure.Exception;

namespace SecureVault.Infrastructure.Licensing;

/// <summary>
/// Public keys trusted by this build. Shipping them inside the signed release binds them to the developer:
/// replacing a key requires replacing the binary itself (licensing_strategy.md §4).
/// Private keys are kept offline by the developer and are never committed (SP-6.10).
/// </summary>
/// <remarks>
/// Протидія РЕ (anti_tamper_strategy.md): відкритий ключ ліцензій не лежить у збірці як готовий PEM-рядок.
/// Він зберігається замаскованим (XOR keystream від SHA-256) і відновлюється лише під час виконання (AT-1).
/// Відновлений PEM звіряється з вбудованим SHA-256 (<see cref="ExpectedKeyDigestHex"/>) сталим часом:
/// підміна замаскованого блоку (щоб підсунути власний ключ і підробляти ліцензії) виявляється на старті (AT-3).
/// Ключ не є секретом — приховування лише підвищує вартість його пошуку та заміни, а не робить його недоступним.
/// </remarks>
public static class TrustedKeys
{
    // Замаскований відкритий ключ ліцензій (RSA-3072, RSA-PSS/SHA-256). Відновлюється у Reassemble().
    private const string MaskedKeyBlobBase64 =
        "dnTnRI/q8x/vsWe2xusKnpcgVbBwwrZf8jXm0WHdQ0prwjS1koDIHJHOYHwoAnQuELENabEF4cbseTkyMzC8alWvzKeuIBYp5Yww"
        + "MkpbaCF5vT86oJdBywG0F0lyOeX879Yl5a8fwwDp1fVTOE1iQ4fThC6sznFpwtwoOrOfzhVsLlqgziwUQBIP/5H48HKgwPqT5QRD"
        + "Sj/8icjESwSCEhfvVwHNmvKHYtvz5jFHIKZoTl4p8fKPUVvhx8kR7pffH/85U2xCDb7UHI5GHYhdAxJst1tOkca2Be/hxmlMslp+"
        + "xjzhz4NQ/p57HfiJGKURYnIVb2pFYGCiyRr8hDknK6BTc1KACDOvR4mT/FvL9SB+WxdNQrIt3cVJM5bWflyOISAMPj8Rx/5M3CTR"
        + "TBtyKqDgZCJ/aVLm+m8Yqcx5CiIIi1OHpOEAmQiHsR0uhqrs7hKTcz0242YW6qWud1HYwyt88t4Lio4xSzQm6dDy8XRgT60lYsVG"
        + "y7PjrNHsnMdRRoMoML37NAVeSUaz2pii2f1vdIITruo8Ixbuhs3yc4Z0yCkSb4m26HkIjw8O480rXmJ/Ko7wi+OYTvmtaaBMBBVq"
        + "c1mu8XB42Enf1YKPTy/WslLC3elvjwvpojIyYCl3jLtr51RPut7uIGA20goyxdfV812AKH5ryYCzMkrkUFepZpehVf7wAL/CSEpC"
        + "d9wn9JE4UFlaxQfx52/P22sC4F4Uk7gTXaYat2mzLmCqnxuv2XyDfKJV1NXVLoQKGWxqtoogIX5oqKRMTsrQlLVfOJp6ipQ8FK4y"
        + "wKBZL7lOPhz97PO7JcN16IvldqlatEPQ";

    // Сід маскування (вбудований; не секрет, лише обфускація).
    private static readonly byte[] ObfuscationSeed = Convert.FromHexString("7b3af1092ce6d45a");

    // SHA-256 справжнього PEM. Розбіжність => блок підмінено.
    private const string ExpectedKeyDigestHex =
        "198f0e731f5504a02ea0f020fb62347653e0dc9d80b6ae1b55ea73c53b99a7ea";

    private static readonly string LicensePublicKeyPemValue = Reassemble();

    /// <summary>License issuing key, RSA-3072, RSA-PSS / SHA-256 (<c>public.pem</c> of the issuer).</summary>
    public static string LicensePublicKeyPem => LicensePublicKeyPemValue;

    private static string Reassemble()
    {
        byte[] masked = Convert.FromBase64String(MaskedKeyBlobBase64);
        byte[] keyStream = KeyStream(masked.Length);
        try
        {
            byte[] pem = new byte[masked.Length];
            for (int i = 0; i < masked.Length; i++)
            {
                pem[i] = (byte)(masked[i] ^ keyStream[i]);
            }

            // Self-integrity (AT-3): відновлений ключ має збігатися з вбудованим еталоном (сталий час).
            byte[] actual = SHA256.HashData(pem);
            byte[] expected = Convert.FromHexString(ExpectedKeyDigestHex);
            if (!CryptographicOperations.FixedTimeEquals(actual, expected))
            {
                throw new IntegrityViolationException(IntegritySubject.RuntimeImage);
            }

            return Encoding.UTF8.GetString(pem);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyStream);
        }
    }

    // Keystream = SHA-256(seed ‖ counterLE)‖… — не одно-байтовий XOR, тому маска нетривіальна.
    private static byte[] KeyStream(int length)
    {
        byte[] output = new byte[length];
        byte[] input = new byte[ObfuscationSeed.Length + sizeof(uint)];
        Array.Copy(ObfuscationSeed, input, ObfuscationSeed.Length);

        int offset = 0;
        uint counter = 0;
        while (offset < length)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(ObfuscationSeed.Length), counter);
            byte[] block = SHA256.HashData(input);
            int take = Math.Min(block.Length, length - offset);
            Array.Copy(block, 0, output, offset, take);
            offset += take;
            counter++;
        }

        return output;
    }
}
