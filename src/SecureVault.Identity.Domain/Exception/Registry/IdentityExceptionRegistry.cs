namespace SecureVault.Identity.Domain.Exception.Registry;

/// <summary>
/// Реєстр кодів винятків сегмента Identity (<c>SVS.IDN.*</c>). Коди іммутабельні;
/// видалені коди позначаються <see cref="System.ObsoleteAttribute"/>.
/// </summary>
public static class IdentityExceptionRegistry
{
    /// <summary>Сегмент бізнес-контексту Identity.</summary>
    public const string Segment = "IDN";

    public const string InvalidUsername = "SVS.IDN.1";
    public const string InvalidPasswordHash = "SVS.IDN.2";
    public const string UsernameAlreadyExists = "SVS.IDN.3";
    public const string InvalidCredentials = "SVS.IDN.4";
    public const string AccountLocked = "SVS.IDN.5";
    public const string InvalidTotpCode = "SVS.IDN.6";
    public const string WeakPassword = "SVS.IDN.7";

    /// <summary>Операція вимагає ролі Administrator (ЛР №5, access_control.md, O14–O15).</summary>
    public const string AdministratorRequired = "SVS.IDN.8";

    /// <summary>Адміністратор не може заблокувати власний обліковий запис.</summary>
    public const string CannotLockSelf = "SVS.IDN.9";

    /// <summary>Цільовий обліковий запис не існує.</summary>
    public const string AccountNotFound = "SVS.IDN.10";
}
