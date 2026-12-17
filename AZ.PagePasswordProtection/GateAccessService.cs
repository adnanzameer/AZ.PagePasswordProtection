using EPiServer;
using EPiServer.Core;
using EPiServer.Web;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AZ.PagePasswordProtection;

/// <summary>Decides which password governs a page, and issues/validates the "unlocked" cookie and form context.</summary>
public sealed class GateAccessService
{
    private const string CookiePrefix = "ppp_";
    private readonly CredentialStore _store;
    private readonly IContentLoader _loader;
    private readonly IContextModeResolver _mode;
    private readonly ILogger<GateAccessService> _log;
    private readonly PagePasswordOptions _o;
    private readonly ITimeLimitedDataProtector _cookieProtector;
    private readonly ITimeLimitedDataProtector _ctxProtector;

    public GateAccessService(CredentialStore store, IContentLoader loader, IContextModeResolver mode,
        IDataProtectionProvider dp, IOptions<PagePasswordOptions> o, ILogger<GateAccessService> log)
    {
        _store = store; _loader = loader; _mode = mode; _o = o.Value; _log = log;
        // Separate purposes so a form token can never be replayed as a cookie, or vice versa.
        _cookieProtector = dp.CreateProtector("AZ.PagePasswordProtection.Unlock.v1").ToTimeLimitedDataProtector();
        _ctxProtector = dp.CreateProtector("AZ.PagePasswordProtection.Form.v1").ToTimeLimitedDataProtector();
    }

    /// <summary>The nearest protected page at or above this one wins, so a child can have its own password.</summary>
    public PageCredential? FindGoverning(ContentReference link)
    {
        var all = _store.GetAll();
        if (all.Count == 0) return null;
        var target = link.ToReferenceWithoutVersion();
        if (_loader.TryGet<IContent>(target, out var self) && all.TryGetValue(self.ContentGuid, out var c)) return c;
        foreach (var ancestor in _loader.GetAncestors(target))
            if (all.TryGetValue(ancestor.ContentGuid, out c)) return c;
        return null;
    }

    public PageCredential? Get(Guid contentGuid) =>
        _store.GetAll().TryGetValue(contentGuid, out var c) ? c : null;

    /// <summary>
    /// Signed-in CMS users are not asked for the customer password when previewing inside the CMS, and also
    /// on the live site if that page has "skip for CMS users" switched on.
    /// </summary>
    public async Task<bool> IsEditorBypassAsync(HttpContext http, PageCredential cred)
    {
        if (!(_mode.CurrentMode != ContextMode.Default || cred.SkipForCmsUsers)) return false;
        bool HasRole(System.Security.Claims.ClaimsPrincipal p) =>
            p.Identity?.IsAuthenticated == true && _o.EditorBypassRoles.Any(p.IsInRole);
        return await OptiIdSupport.FindAsync(http, _o, HasRole, _log) != null;
    }

    private static string CookieName(Guid g) => CookiePrefix + g.ToString("N");

    public bool HasValidUnlock(HttpContext http, PageCredential cred)
    {
        if (!http.Request.Cookies.TryGetValue(CookieName(cred.ContentGuid), out var token) || string.IsNullOrEmpty(token))
            return false;
        try
        {
            // Throws if tampered, expired or signed with another key. Version check revokes after rotation.
            return _cookieProtector.Unprotect(token) == $"{cred.ContentGuid:N}|{cred.Version}";
        }
        catch (System.Security.Cryptography.CryptographicException) { return false; }
    }

    public void IssueUnlock(HttpContext http, PageCredential cred)
    {
        var token = _cookieProtector.Protect($"{cred.ContentGuid:N}|{cred.Version}", _o.UnlockDuration);
        http.Response.Cookies.Append(CookieName(cred.ContentGuid), token, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,   // Lax so links from a customer's email still arrive unlocked
            IsEssential = true,
            Path = "/",
            MaxAge = _o.UnlockDuration
        });
    }

    /// <summary>Signed, short-lived form field naming the protected page and where to return. Not user-editable.</summary>
    public string CreateFormContext(Guid rootGuid, string returnPath) =>
        _ctxProtector.Protect($"{rootGuid:N}|{returnPath}", TimeSpan.FromMinutes(30));

    public bool TryReadFormContext(string? token, out Guid rootGuid, out string returnPath)
    {
        rootGuid = Guid.Empty; returnPath = "/";
        if (string.IsNullOrEmpty(token)) return false;
        try
        {
            var parts = _ctxProtector.Unprotect(token).Split('|', 2);
            if (parts.Length != 2 || !Guid.TryParseExact(parts[0], "N", out rootGuid)) return false;
            // Only same-site relative paths: blocks open redirects even if the signing key were ever misused.
            returnPath = parts[1].StartsWith('/') && !parts[1].StartsWith("//") && !parts[1].StartsWith("/\\") ? parts[1] : "/";
            return true;
        }
        catch (System.Security.Cryptography.CryptographicException) { return false; }
    }
}
