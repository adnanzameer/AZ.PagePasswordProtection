using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AZ.PagePasswordProtection;

/// <summary>The admin screen's requirement: a signed-in user in one of <see cref="PagePasswordOptions.ManagerRoles"/>.</summary>
public sealed class ManagerRequirement : IAuthorizationRequirement { }

/// <summary>
/// Succeeds for a manager signed in with the site's default scheme or, when the default scheme does not see the user
/// (Opti ID not being the default outside the CMS shell), with Opti ID. No site-side path workaround is needed.
/// </summary>
internal sealed class ManagerHandler : AuthorizationHandler<ManagerRequirement>
{
    private readonly IHttpContextAccessor _http;
    private readonly PagePasswordOptions _o;
    private readonly ILogger<ManagerHandler> _log;

    public ManagerHandler(IHttpContextAccessor http, IOptions<PagePasswordOptions> o, ILogger<ManagerHandler> log)
    { _http = http; _o = o.Value; _log = log; }

    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, ManagerRequirement requirement)
    {
        bool IsManager(System.Security.Claims.ClaimsPrincipal p) =>
            p.Identity?.IsAuthenticated == true && _o.ManagerRoles.Any(p.IsInRole);

        if (IsManager(context.User)) { context.Succeed(requirement); return; }

        var http = _http.HttpContext;
        if (http == null) return;
        var principal = await OptiIdSupport.FindAsync(http, _o, IsManager, _log);
        if (principal != null)
        {
            http.User = principal; // so the screen knows who is acting (audit log)
            context.Succeed(requirement);
        }
    }
}
