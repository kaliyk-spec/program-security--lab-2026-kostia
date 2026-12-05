namespace SecureVault.Vault.Application.Query;

/// <summary>O3: прочитати вміст власного секрету.</summary>
public sealed record GetSecretAQ(Guid SecretId);

/// <summary>O2: метадані власних секретів.</summary>
public sealed record ListSecretsMetadataAQ;

/// <summary>O9: метадані всіх секретів (лише Administrator, без вмісту).</summary>
public sealed record ListAllSecretsMetadataAQ;
