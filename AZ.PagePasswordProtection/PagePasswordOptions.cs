namespace AZ.PagePasswordProtection;

/// <summary>Tunable settings. Defaults are conservative; adjust after observing real traffic.</summary>
public class PagePasswordOptions
{
    /// <summary>How long a visitor stays unlocked after entering the password.</summary>
    public TimeSpan UnlockDuration { get; set; } = TimeSpan.FromHours(8);

    /// <summary>Wrong attempts (per visitor IP and protected page) allowed inside <see cref="FailureWindow"/>.</summary>
    public int MaxFailedAttempts { get; set; } = 5;
    public TimeSpan FailureWindow { get; set; } = TimeSpan.FromMinutes(15);
    /// <summary>Soft block applied once the limit is hit. It self-expires, so there is no permanent lockout.</summary>
    public TimeSpan BlockDuration { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>
    /// Extra authentication scheme names to try for the admin screen and for recognising signed-in CMS users on the
    /// public site. Usually not needed: when Opti ID is present its scheme is detected automatically.
    /// </summary>
    public string[] AuthenticationSchemes { get; set; } = Array.Empty<string>();

    /// <summary>Roles allowed to create, rotate and remove page passwords.</summary>
    public string[] ManagerRoles { get; set; } = { "CmsAdmins", "WebAdmins", "Administrators" };

    /// <summary>Roles that may view protected pages in edit/preview mode without the password.</summary>
    public string[] EditorBypassRoles { get; set; } = { "CmsEditors", "CmsAdmins", "WebAdmins", "Administrators" };
}
