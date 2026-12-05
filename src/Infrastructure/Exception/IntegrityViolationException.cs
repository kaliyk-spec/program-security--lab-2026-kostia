using SecureVault.Infrastructure.Exception.Abstracts;
using SecureVault.Infrastructure.Exception.Registry;

namespace SecureVault.Infrastructure.Exception;

/// <summary>Kind of protected data whose verification failed.</summary>
public enum IntegritySubject
{
    /// <summary>Secret payload or wrapped DEK (AES-GCM tag), I-1.</summary>
    SecretPayload,

    /// <summary>Secret metadata record MAC, I-2.</summary>
    SecretRecord,

    /// <summary>Audit log HMAC chain, I-3.</summary>
    AuditChain,

    /// <summary>Identity account record MAC, I-4.</summary>
    AccountRecord,

    /// <summary>License file RSA-PSS signature, I-11.</summary>
    License,

    /// <summary>Release manifest signature or package SHA-256, I-8.</summary>
    ReleaseArtifact,

    /// <summary>Executing assembly image or runtime environment: self-integrity / anti-tamper (AT-1…AT-4, anti_tamper_strategy.md).</summary>
    RuntimeImage,
}

/// <summary>
/// Protected data was modified or does not originate from a holder of the key.
/// The caller must deny the operation (fail securely, SP-4.5), write an audit record and alert the owner.
/// </summary>
public sealed class IntegrityViolationException : AInfrastructureException
{
    /// <summary>Creates the exception.</summary>
    /// <param name="subject">Kind of data that failed verification.</param>
    /// <param name="brokenSequence">For the audit chain: first sequence number that failed.</param>
    /// <param name="innerException">Original library exception, if any.</param>
    public IntegrityViolationException(
        IntegritySubject subject,
        long? brokenSequence = null,
        System.Exception? innerException = null)
        : base(InfrastructureExceptionRegistry.IntegrityViolation, "Integrity verification failed.", innerException)
    {
        Subject = subject;
        BrokenSequence = brokenSequence;
    }

    /// <summary>Kind of data that failed verification.</summary>
    public IntegritySubject Subject { get; }

    /// <summary>First broken audit sequence number, if applicable.</summary>
    public long? BrokenSequence { get; }
}
