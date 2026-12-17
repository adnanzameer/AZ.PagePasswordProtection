using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;

namespace AZ.PagePasswordProtection;

[Route("page-password")]
public sealed class PageUnlockController : Controller
{
    private readonly GateAccessService _access;
    private readonly AttemptThrottle _throttle;
    private readonly IAntiforgery _antiforgery;
    private readonly ILogger<PageUnlockController> _log;
    private readonly GateTextStore _texts;

    public PageUnlockController(GateAccessService access, AttemptThrottle throttle, IAntiforgery antiforgery,
        ILogger<PageUnlockController> log, GateTextStore texts)
    { _access = access; _throttle = throttle; _antiforgery = antiforgery; _log = log; _texts = texts; }

    [HttpPost("unlock")]
    [ValidateAntiForgeryToken]
    public IActionResult Unlock([FromForm] string? password, [FromForm] string? ctx)
    {
        if (!_access.TryReadFormContext(ctx, out var rootGuid, out var returnPath))
            return Prompt(null, _texts.Get().Expired, StatusCodes.Status400BadRequest, returnPath);

        var cred = _access.Get(rootGuid);
        if (cred == null) return LocalRedirect(returnPath); // protection was removed meanwhile

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        if (_throttle.IsBlocked(rootGuid, ip, out var retryAfter))
        {
            Response.Headers["Retry-After"] = ((int)Math.Ceiling(retryAfter.TotalSeconds)).ToString();
            _log.LogWarning("Page password throttled for {ContentGuid} from {Ip}", rootGuid, ip);
            return Prompt(rootGuid, _texts.Get().TooManyAttempts,
                StatusCodes.Status429TooManyRequests, returnPath);
        }

        if (!PasswordService.Verify(password, cred))
        {
            _throttle.RecordFailure(rootGuid, ip);
            _log.LogWarning("Page password: wrong password for {ContentGuid} from {Ip}", rootGuid, ip); // never log the attempt
            return Prompt(rootGuid, _texts.Get().WrongPassword, StatusCodes.Status401Unauthorized, returnPath);
        }

        _throttle.Reset(rootGuid, ip);
        _access.IssueUnlock(HttpContext, cred);
        _log.LogInformation("Page password unlocked for {ContentGuid} from {Ip}", rootGuid, ip);
        return LocalRedirect(returnPath);
    }

    private IActionResult Prompt(Guid? rootGuid, string error, int status, string returnPath)
    {
        var tokens = _antiforgery.GetAndStoreTokens(HttpContext);
        var ctx = rootGuid.HasValue ? _access.CreateFormContext(rootGuid.Value, returnPath) : "";
        GatePage.ApplySecurityHeaders(Response);
        return new ContentResult
        {
            StatusCode = status,
            ContentType = "text/html; charset=utf-8",
            Content = GatePage.Render(_texts.Get(), ctx, tokens.FormFieldName, tokens.RequestToken ?? "", error)
        };
    }
}
