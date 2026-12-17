using Microsoft.AspNetCore.Http;
using EPiServer.Web.Routing;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.Extensions.Logging;

namespace AZ.PagePasswordProtection;

/// <summary>
/// Runs before every page action. If the page (or an ancestor) has a page password and the visitor has not
/// unlocked it, the real page never executes: the password prompt is returned instead.
/// </summary>
public sealed class PagePasswordFilter : IAsyncActionFilter, IOrderedFilter
{
    public int Order => -1000; // ahead of site-specific filters so nothing renders or queries first

    private readonly IContentRouteHelper _route;
    private readonly GateAccessService _access;
    private readonly IAntiforgery _antiforgery;
    private readonly ILogger<PagePasswordFilter> _log;
    private readonly GateTextStore _texts;

    public PagePasswordFilter(IContentRouteHelper route, GateAccessService access, IAntiforgery antiforgery,
        ILogger<PagePasswordFilter> log, GateTextStore texts)
    { _route = route; _access = access; _antiforgery = antiforgery; _log = log; _texts = texts; }

    public async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        var content = _route.Content;
        var cred = content == null ? null : _access.FindGoverning(content.ContentLink);
        if (cred == null) { await next(); return; }

        var http = context.HttpContext;
        if (await _access.IsEditorBypassAsync(http, cred) || _access.HasValidUnlock(http, cred))
        {
            // Protected content must never sit in a shared cache or a search index.
            http.Response.Headers["Cache-Control"] = "private, no-store";
            http.Response.Headers["X-Robots-Tag"] = "noindex, nofollow";
            await next();
            return;
        }

        var tokens = _antiforgery.GetAndStoreTokens(http);
        var returnPath = $"{http.Request.PathBase}{http.Request.Path}";
        var ctx = _access.CreateFormContext(cred.ContentGuid, returnPath);
        GatePage.ApplySecurityHeaders(http.Response);
        context.Result = new ContentResult
        {
            StatusCode = StatusCodes.Status401Unauthorized, // keeps crawlers and caches from treating it as content
            ContentType = "text/html; charset=utf-8",
            Content = GatePage.Render(_texts.Get(), ctx, tokens.FormFieldName, tokens.RequestToken ?? "", null)
        };
        _log.LogDebug("Page password shown for {ContentGuid}", cred.ContentGuid);
    }
}
