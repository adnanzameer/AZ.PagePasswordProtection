namespace AZ.PagePasswordProtection;

public sealed class PagePasswordAdminViewModel
{
    public string? Message { get; set; }
    public IssuedPassword? Issued { get; set; }
    public List<ProtectedPageRow> Rows { get; set; } = new();
}

/// <summary>A password that was just generated. Shown once, then only available through Show.</summary>
public sealed record IssuedPassword(string PageName, string Password, string PageUrl);

public sealed class ProtectedPageRow
{
    public Guid ContentGuid { get; set; }
    public string PageName { get; set; } = "";
    public bool HasStoredPassword { get; set; }
    public bool SkipForCmsUsers { get; set; }
    public DateTime UpdatedUtc { get; set; }
    public string UpdatedBy { get; set; } = "";
}
