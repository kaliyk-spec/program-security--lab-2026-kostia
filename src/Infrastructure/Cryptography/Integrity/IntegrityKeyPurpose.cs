namespace SecureVault.Infrastructure.Cryptography.Integrity;

/// <summary>HKDF <c>info</c> prefixes. One key per purpose; a key is never reused for another task.</summary>
public static class IntegrityKeyPurpose
{
    /// <summary>KEK for wrapping DEKs (I-1).</summary>
    public const string VaultKek = "SVS.Vault.KEK";

    /// <summary>HMAC of secret metadata records (I-2).</summary>
    public const string SecretRecordMac = "SVS.Vault.RecordMac";

    /// <summary>HMAC chain of the audit log (I-3).</summary>
    public const string AuditChain = "SVS.Audit.Chain";

    /// <summary>HMAC of Identity account records (I-4).</summary>
    public const string AccountMac = "SVS.Identity.AccountMac";

    /// <summary>Key check value of the master key (I-7).</summary>
    public const string KeyCheck = "SVS.KeyCheck";
}
