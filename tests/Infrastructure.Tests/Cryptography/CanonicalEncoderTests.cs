using SecureVault.Infrastructure.Cryptography.Integrity;

namespace SecureVault.Infrastructure.Tests.Cryptography;

public class CanonicalEncoderTests
{
    [Fact]
    public void Encoding_IsUnambiguous_ForShiftedFieldBoundaries()
    {
        byte[] a = new CanonicalEncoder("t").AddString("ab").AddString("c").ToArray();
        byte[] b = new CanonicalEncoder("t").AddString("a").AddString("bc").ToArray();

        Assert.NotEqual(a, b);
    }

    [Fact]
    public void Encoding_DistinguishesNullFromValue()
    {
        byte[] withNull = new CanonicalEncoder("t").AddOptionalGuid(null).ToArray();
        byte[] withEmpty = new CanonicalEncoder("t").AddOptionalGuid(Guid.Empty).ToArray();

        Assert.NotEqual(withNull, withEmpty);
    }

    [Fact]
    public void Encoding_RejectsNonUtcTime()
    {
        var local = new DateTime(2026, 11, 6, 12, 0, 0, DateTimeKind.Local);

        Assert.Throws<ArgumentException>(() => new CanonicalEncoder("t").AddUtc(local));
    }
}
