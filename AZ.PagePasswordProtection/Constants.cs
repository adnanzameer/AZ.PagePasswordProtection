namespace AZ.PagePasswordProtection;

public static class Constants
{
    /// <summary>Authorization policy guarding the admin screen. Its roles come from <see cref="PagePasswordOptions.ManagerRoles"/>.</summary>
    public const string PolicyName = "pagepassword:manage";
}
