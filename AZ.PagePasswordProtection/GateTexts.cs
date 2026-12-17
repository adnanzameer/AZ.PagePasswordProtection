using EPiServer.Data;
using EPiServer.Data.Dynamic;
using Microsoft.Extensions.Caching.Memory;

namespace AZ.PagePasswordProtection;

/// <summary>Editable wording of the unlock page. Plain text only; it is always HTML-encoded when rendered.</summary>
public sealed record GateTexts(
    string Title,
    string Heading,
    string Intro,
    string PasswordLabel,
    string ButtonLabel,
    string WrongPassword,
    string TooManyAttempts,
    string Expired)
{
    public const int MaxLength = 200;
    public const int MaxIntroLength = 500;

    public static readonly GateTexts Defaults = new(
        Title: "Password required",
        Heading: "This page is password protected",
        Intro: "",
        PasswordLabel: "Password",
        ButtonLabel: "View page",
        WrongPassword: "That password is not correct.",
        TooManyAttempts: "Too many attempts. Please wait a few minutes and try again.",
        Expired: "This page has expired. Please try again.");
}

/// <summary>Stored form of <see cref="GateTexts"/>. A single row; empty fields fall back to the defaults.</summary>
[EPiServerDataStore(AutomaticallyCreateStore = true, AutomaticallyRemapStore = true)]
public class GateTextSettings : IDynamicData
{
    public Identity Id { get; set; } = Identity.NewIdentity(Guid.NewGuid());
    public string Title { get; set; } = "";
    public string Heading { get; set; } = "";
    public string Intro { get; set; } = "";
    public string PasswordLabel { get; set; } = "";
    public string ButtonLabel { get; set; } = "";
    public string WrongPassword { get; set; } = "";
    public string TooManyAttempts { get; set; } = "";
    public string Expired { get; set; } = "";
    public DateTime UpdatedUtc { get; set; }
    public string UpdatedBy { get; set; } = "";
}

public sealed class GateTextStore
{
    private const string CacheKey = "AZ.PagePasswordProtection.GateTexts";
    private static readonly TimeSpan CacheTtl = TimeSpan.FromSeconds(30);
    private readonly object _writeLock = new();
    private readonly IMemoryCache _cache;

    public GateTextStore(IMemoryCache cache) => _cache = cache;

    private static DynamicDataStore Store =>
        DynamicDataStoreFactory.Instance.GetStore(typeof(GateTextSettings))
        ?? DynamicDataStoreFactory.Instance.CreateStore(typeof(GateTextSettings));

    public GateTexts Get() =>
        _cache.GetOrCreate(CacheKey, e =>
        {
            e.AbsoluteExpirationRelativeToNow = CacheTtl;
            var s = Store.Items<GateTextSettings>().ToList().FirstOrDefault();
            var d = GateTexts.Defaults;
            string Or(string? v, string fallback) => string.IsNullOrWhiteSpace(v) ? fallback : v;
            return s == null ? d : new GateTexts(
                Or(s.Title, d.Title), Or(s.Heading, d.Heading), s.Intro ?? "", Or(s.PasswordLabel, d.PasswordLabel),
                Or(s.ButtonLabel, d.ButtonLabel), Or(s.WrongPassword, d.WrongPassword),
                Or(s.TooManyAttempts, d.TooManyAttempts), Or(s.Expired, d.Expired));
        })!;

    public void Save(GateTexts t, string updatedBy)
    {
        lock (_writeLock)
        {
            var row = Store.Items<GateTextSettings>().ToList().FirstOrDefault() ?? new GateTextSettings();
            row.Title = Clean(t.Title, GateTexts.MaxLength); row.Heading = Clean(t.Heading, GateTexts.MaxLength);
            row.Intro = Clean(t.Intro, GateTexts.MaxIntroLength);
            row.PasswordLabel = Clean(t.PasswordLabel, GateTexts.MaxLength); row.ButtonLabel = Clean(t.ButtonLabel, GateTexts.MaxLength);
            row.WrongPassword = Clean(t.WrongPassword, GateTexts.MaxLength);
            row.TooManyAttempts = Clean(t.TooManyAttempts, GateTexts.MaxLength); row.Expired = Clean(t.Expired, GateTexts.MaxLength);
            row.UpdatedUtc = DateTime.UtcNow; row.UpdatedBy = updatedBy;
            Store.Save(row);
            _cache.Remove(CacheKey);
        }
    }

    public void Reset()
    {
        lock (_writeLock)
        {
            foreach (var row in Store.Items<GateTextSettings>().ToList()) Store.Delete(row.Id);
            _cache.Remove(CacheKey);
        }
    }

    // Plain text only: trim, drop control characters, cap the length.
    private static string Clean(string? value, int max)
    {
        var s = new string((value ?? "").Where(c => !char.IsControl(c)).ToArray()).Trim();
        return s.Length > max ? s[..max] : s;
    }
}
