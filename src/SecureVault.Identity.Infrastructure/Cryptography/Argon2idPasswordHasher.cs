using System.Security.Cryptography;
using System.Text;
using Konscious.Security.Cryptography;
using SecureVault.Identity.Domain.OutsourceContract;

namespace SecureVault.Identity.Infrastructure.Cryptography;

/// <summary>
/// Реалізація <see cref="IPasswordHasher"/> на Argon2id (SP-7.2.4). Сіль унікальна
/// для кожного пароля; параметри зберігаються разом із результатом. Перевірка —
/// стала за часом.
/// </summary>
public sealed class Argon2idPasswordHasher : IPasswordHasher
{
    // Параметри згідно з рекомендаціями OWASP (переглядаються періодично).
    private const int SaltSize = 16;
    private const int HashSize = 32;
    private const int MemoryKib = 19456; // ~19 MiB
    private const int Iterations = 2;
    private const int Parallelism = 1;

    /// <inheritdoc />
    public string Hash(string password)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] hash = Compute(password, salt, MemoryKib, Iterations, Parallelism, HashSize);
        return string.Join('$',
            "argon2id",
            "v=19",
            $"m={MemoryKib},t={Iterations},p={Parallelism}",
            Convert.ToBase64String(salt),
            Convert.ToBase64String(hash));
    }

    /// <inheritdoc />
    public bool Verify(string password, string encodedHash)
    {
        try
        {
            var parts = encodedHash.Split('$');
            if (parts.Length != 5 || parts[0] != "argon2id")
            {
                return false;
            }

            var p = parts[2].Split(',');
            int memory = int.Parse(p[0][2..]);
            int iterations = int.Parse(p[1][2..]);
            int parallelism = int.Parse(p[2][2..]);
            byte[] salt = Convert.FromBase64String(parts[3]);
            byte[] expected = Convert.FromBase64String(parts[4]);

            byte[] actual = Compute(password, salt, memory, iterations, parallelism, expected.Length);
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch
        {
            return false;
        }
    }

    private static byte[] Compute(string password, byte[] salt, int memoryKib, int iterations, int parallelism, int size)
    {
        using var argon2 = new Argon2id(Encoding.UTF8.GetBytes(password))
        {
            Salt = salt,
            MemorySize = memoryKib,
            Iterations = iterations,
            DegreeOfParallelism = parallelism
        };

        return argon2.GetBytes(size);
    }
}
