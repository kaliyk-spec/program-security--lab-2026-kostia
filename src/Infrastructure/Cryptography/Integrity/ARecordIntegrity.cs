using System.Security.Cryptography;
using SecureVault.Infrastructure.Exception;

namespace SecureVault.Infrastructure.Cryptography.Integrity;

/// <summary>
/// Base for HMAC-SHA256 protection of a database record (I-2, I-4). The key is derived from the master key
/// and never stored in the database, so an attacker with write access to the DB cannot recompute the MAC.
/// </summary>
/// <typeparam name="TRecord">Canonical projection of the protected fields.</typeparam>
public abstract class ARecordIntegrity<TRecord>
    where TRecord : class
{
    private readonly IIntegrityKeyProvider _keys;

    /// <summary>Creates the service.</summary>
    /// <param name="keys">Derived key provider.</param>
    protected ARecordIntegrity(IIntegrityKeyProvider keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        _keys = keys;
    }

    /// <summary>HKDF purpose of the MAC key.</summary>
    protected abstract string KeyPurpose { get; }

    /// <summary>Subject reported on failure.</summary>
    protected abstract IntegritySubject Subject { get; }

    /// <summary>Computes the MAC with the active key; call on create and on every change of protected fields.</summary>
    /// <param name="record">Protected fields.</param>
    public MacTag Protect(TRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        int version = _keys.ActiveKeyVersion;
        return new MacTag(ComputeMac(record, version), version);
    }

    /// <summary>Verifies the stored MAC; call on every load, before any domain policy.</summary>
    /// <param name="record">Protected fields as loaded from the DB.</param>
    /// <param name="tag">Stored MAC.</param>
    /// <exception cref="IntegrityViolationException">Record was modified.</exception>
    /// <exception cref="MasterKeyException">MAC key version is unknown.</exception>
    public void Verify(TRecord record, MacTag tag)
    {
        ArgumentNullException.ThrowIfNull(record);
        ArgumentNullException.ThrowIfNull(tag);
        byte[] expected = ComputeMac(record, tag.MacKeyVersion);
        if (!CryptographicOperations.FixedTimeEquals(expected, tag.Mac))
        {
            throw new IntegrityViolationException(Subject);
        }
    }

    /// <summary>Encodes the protected fields canonically.</summary>
    /// <param name="record">Protected fields.</param>
    protected abstract byte[] Encode(TRecord record);

    private byte[] ComputeMac(TRecord record, int version) =>
        HmacComputer.Compute(_keys, KeyPurpose, version, Encode(record));
}
