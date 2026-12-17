using System.Collections.Concurrent;
using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace AZ.PagePasswordProtection;

/// <summary>
/// Lets the add-on work with and without Opti ID, with no reference to any Opti ID package.
///
/// Why this is needed: when Opti ID is not the default authentication scheme (for example a site that keeps its own
/// sign-in for visitors and uses Opti ID only for the CMS back office), a request outside the CMS shell
/// (/page-passwords, or a live-site preview) is authenticated with the default scheme, so a user signed in with
/// Opti ID looks anonymous. The add-on therefore also tries the Opti ID scheme itself.
///
/// Safety: if Opti ID is registered but not configured (for example on a developer machine), authenticating with its
/// scheme throws. Any failure is caught, logged once, and that scheme is not tried again, so the site keeps working.
/// </summary>
internal static class OptiIdSupport
{
    private static readonly Lazy<string?> Detected = new(Detect);
    private static readonly ConcurrentDictionary<string, bool> Broken = new(StringComparer.Ordinal);

    /// <summary>Opti ID scheme (if present in the running site) plus any configured schemes. Empty without Opti ID.</summary>
    public static IReadOnlyList<string> Schemes(PagePasswordOptions options) =>
        options.AuthenticationSchemes
            .Concat(Detected.Value is { } d ? new[] { d } : Array.Empty<string>())
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Distinct(StringComparer.Ordinal)
            .ToList();

    /// <summary>
    /// Returns the first principal, from the request's own user or from an Opti ID / configured scheme, that
    /// <paramref name="accept"/> approves. Never throws.
    /// </summary>
    public static async Task<ClaimsPrincipal?> FindAsync(
        HttpContext http, PagePasswordOptions options, Func<ClaimsPrincipal, bool> accept, ILogger log)
    {
        if (accept(http.User)) return http.User;

        var provider = http.RequestServices.GetService(typeof(IAuthenticationSchemeProvider)) as IAuthenticationSchemeProvider;
        foreach (var scheme in Schemes(options))
        {
            if (Broken.ContainsKey(scheme)) continue;
            try
            {
                if (provider != null && await provider.GetSchemeAsync(scheme) == null) continue; // not registered on this site
                var result = await http.AuthenticateAsync(scheme);
                if (result.Succeeded && result.Principal != null && accept(result.Principal)) return result.Principal;
            }
            catch (Exception ex)
            {
                // Typically "Opti ID is registered but not configured here". Stop trying this scheme for the process.
                if (Broken.TryAdd(scheme, true))
                    log.LogWarning(ex, "Page password: authentication scheme {Scheme} is unusable and will be skipped", scheme);
            }
        }
        return null;
    }

    private static string? Detect()
    {
        try
        {
            foreach (var asm in AppDomain.CurrentDomain.GetAssemblies())
            {
                if (asm.IsDynamic) continue;
                Type? type;
                try { type = asm.GetType("EPiServer.OptimizelyIdentity.OptimizelyIdentityDefaults", throwOnError: false); }
                catch (Exception) { continue; }
                var field = type?.GetField("SchemeName", BindingFlags.Public | BindingFlags.Static);
                if (field?.GetValue(null) is string name && name.Length > 0) return name;
            }
        }
        catch (Exception) { /* detection is best effort; never break the site */ }
        return null;
    }
}
