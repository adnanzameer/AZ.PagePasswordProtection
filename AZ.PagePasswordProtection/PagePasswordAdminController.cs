using EPiServer;
using EPiServer.Core;
using EPiServer.Web.Routing;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;

namespace AZ.PagePasswordProtection;

/// <summary>Admin screen: protect a page, rotate or reveal its password, or remove protection.</summary>
[Authorize(Policy = Constants.PolicyName)]
[Route("page-passwords")]
public sealed class PagePasswordAdminController : Controller
{
    private readonly CredentialStore _store;
    private readonly IContentLoader _loader;
    private readonly IUrlResolver _urls;
    private readonly GateAccessService _access;
    private readonly ILogger<PagePasswordAdminController> _log;

    public PagePasswordAdminController(CredentialStore store, IContentLoader loader, IUrlResolver urls,
        GateAccessService access, ILogger<PagePasswordAdminController> log)
    { _store = store; _loader = loader; _urls = urls; _access = access; _log = log; }

    private string Who => User.Identity?.Name ?? "unknown";

    [HttpGet("")]
    public IActionResult Index() => Screen(null, null);

    /// <summary>One level of the page tree, loaded on demand when a node is expanded.</summary>
    [HttpGet("children")]
    public IActionResult Children([FromQuery] int parent)
    {
        var link = parent <= 0 ? ContentReference.RootPage : new ContentReference(parent);
        var all = _store.GetAll();
        var items = _loader.GetChildren<PageData>(link)
            .Where(p => p.ContentLink.ID != ContentReference.WasteBasket.ID)
            .Select(p =>
            {
                var own = all.ContainsKey(p.ContentGuid);
                string? inheritedFrom = null;
                if (!own && _access.FindGoverning(p.ContentLink) is { } gov)
                    inheritedFrom = _loader.TryGet<IContent>(gov.ContentGuid, out var g) ? g.Name : "a parent page";
                return new
                {
                    id = p.ContentLink.ID,
                    guid = p.ContentGuid,
                    name = p.Name,
                    hasChildren = _loader.GetChildren<PageData>(p.ContentLink).Any(),
                    own,
                    inheritedFrom
                };
            }).ToList();
        Response.Headers["Cache-Control"] = "no-store";
        return Json(items);
    }

    [HttpPost("protect"), ValidateAntiForgeryToken]
    public IActionResult Protect([FromForm] string? pageId)
    {
        if (!int.TryParse(pageId, out var id) || !_loader.TryGet<PageData>(new ContentReference(id), out var page))
            return Screen("No page found with that ID.", null);
        return Issue(page, "protected");
    }

    [HttpPost("rotate"), ValidateAntiForgeryToken]
    public IActionResult Rotate([FromForm] Guid contentGuid)
    {
        if (_store.GetAll().ContainsKey(contentGuid) && _loader.TryGet<PageData>(contentGuid, out var page))
            return Issue(page, "rotated");
        return Screen("That page is not protected.", null);
    }

    /// <summary>Returns a stored password to an admin on request. Every reveal is audited.</summary>
    [HttpPost("reveal"), ValidateAntiForgeryToken]
    public IActionResult Reveal([FromForm] Guid contentGuid)
    {
        Response.Headers["Cache-Control"] = "no-store";
        var password = _access.Get(contentGuid) is { } cred ? _store.RevealPassword(cred) : null;
        if (password == null) return NotFound();
        _log.LogWarning("Page password revealed for {ContentGuid} by {User}", contentGuid, Who);
        return Json(new { password });
    }

    [HttpPost("cms-access"), ValidateAntiForgeryToken]
    public IActionResult CmsAccess([FromForm] Guid contentGuid, [FromForm] bool skip)
    {
        if (!_store.SetSkipForCmsUsers(contentGuid, skip, Who))
            return Screen("That page is not protected.", null);
        _log.LogWarning("Page password: CMS users skip={Skip} for {ContentGuid} set by {User}", skip, contentGuid, Who);
        return Screen(skip ? "Signed-in CMS users can now view that page without the password."
                           : "Everyone, including CMS users, now needs the password for that page.", null);
    }

    [HttpPost("remove"), ValidateAntiForgeryToken]
    public IActionResult Remove([FromForm] Guid contentGuid)
    {
        var removed = _store.Remove(contentGuid);
        if (removed) _log.LogWarning("Page password removed for {ContentGuid} by {User}", contentGuid, Who);
        return Screen(removed ? "Protection removed. The page is now public." : "That page is not protected.", null);
    }

    private IActionResult Issue(PageData page, string action)
    {
        var password = PasswordService.Generate();
        _store.Set(page.ContentGuid, password, Who);
        // Audit the event, never the secret.
        _log.LogWarning("Page password {Action} for {ContentGuid} by {User}", action, page.ContentGuid, Who);
        return Screen(null, new IssuedPassword(page.Name, password, _urls.GetUrl(page.ContentLink) ?? ""));
    }

    private IActionResult Screen(string? message, IssuedPassword? issued)
    {
        var model = new PagePasswordAdminViewModel { Message = message, Issued = issued };
        foreach (var c in _store.GetAll().Values.OrderBy(c => c.UpdatedUtc))
        {
            model.Rows.Add(new ProtectedPageRow
            {
                ContentGuid = c.ContentGuid,
                PageName = _loader.TryGet<IContent>(c.ContentGuid, out var content) ? content.Name : "(page deleted)",
                HasStoredPassword = !string.IsNullOrEmpty(c.EncryptedPassword),
                SkipForCmsUsers = c.SkipForCmsUsers,
                UpdatedUtc = c.UpdatedUtc,
                UpdatedBy = c.UpdatedBy
            });
        }
        Response.Headers["Cache-Control"] = "no-store"; // the page can show a password
        return View("Index", model);
    }
}
