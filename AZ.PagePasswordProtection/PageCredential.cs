using EPiServer.Data;
using EPiServer.Data.Dynamic;

namespace AZ.PagePasswordProtection;

/// <summary>
/// One password per protected page. Visitors are checked against a salted PBKDF2 hash. A second copy,
/// encrypted with ASP.NET Data Protection, exists only so admins can look the password up again.
/// </summary>
[EPiServerDataStore(AutomaticallyCreateStore = true, AutomaticallyRemapStore = true)]
public class PageCredential : IDynamicData
{
    public Identity Id { get; set; } = Identity.NewIdentity(Guid.NewGuid());
    public Guid ContentGuid { get; set; }
    public string Hash { get; set; } = "";
    public string Salt { get; set; } = "";
    public int Iterations { get; set; }
    /// <summary>Bumped on every rotation. Unlock cookies carry it, so rotating revokes all existing sessions.</summary>
    public int Version { get; set; }
    public DateTime UpdatedUtc { get; set; }
    public string UpdatedBy { get; set; } = "";
    /// <summary>The password, encrypted at rest. Empty for passwords created before this field existed.</summary>
    public string EncryptedPassword { get; set; } = "";
    /// <summary>When true, signed-in CMS users (see EditorBypassRoles) can view the page without the password.</summary>
    public bool SkipForCmsUsers { get; set; }
}
