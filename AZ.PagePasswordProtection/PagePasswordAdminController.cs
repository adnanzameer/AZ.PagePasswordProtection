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
    private readonly GateTextStore _texts;

    public PagePasswordAdminController(CredentialStore store, IContentLoader loader, IUrlResolver urls,
        GateAccessService access, ILogger<PagePasswordAdminController> log, GateTextStore texts)
    { _store = store; _loader = loader; _urls = urls; _access = access; _log = log; _texts = texts; }

    private string Who => User.Identity?.Name ?? "unknown";
    // Every POST below redirects back here (Post/Redirect/Get), so refreshing the browser
    // never re-submits an action, and the CMS shell loads normally on this URL.
    // The redirect carries only a message index and a page GUID, never a password.
    // The admin must hold the manage policy to see the password; each display is audit-logged.
    private static readonly string[] Messages =
    {
        "No page found with that ID.",
        "That page is not protected.",
        "Signed-in CMS users can now view that page without the password.",
        "Everyone, including CMS users, now needs the password for that page.",
        "Protection removed. The page is now public.",
        "Unlock page text saved.",
        "Unlock page text reset to the defaults."
    };

    [HttpGet("")]
    public IActionResult Index([FromQuery] Guid? issued, [FromQuery] int? m)
    {
        IssuedPassword? card = null;
        if (issued is { } guid
            && _access.Get(guid) is { } cred && _store.RevealPassword(cred) is { } password
            && _loader.TryGet<PageData>(guid, out var page))
        {
            _log.LogWarning("Page password shown after issue for {ContentGuid} to {User}", guid, Who);
            card = new IssuedPassword(page.Name, password, _urls.GetUrl(page.ContentLink) ?? "");
        }
        var message = m is >= 0 && m < Messages.Length ? Messages[m.Value] : null;
        return Screen(message, card);
    }

    private IActionResult Back(string? message = null, Guid? issuedFor = null)
    {
        var idx = message == null ? -1 : Array.IndexOf(Messages, message);
        return RedirectToAction(nameof(Index), new { m = idx >= 0 ? idx : (int?)null, issued = issuedFor });
    }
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
            return Back("No page found with that ID.");
        return Issue(page, "protected");
    }

    [HttpPost("rotate"), ValidateAntiForgeryToken]
    public IActionResult Rotate([FromForm] Guid contentGuid)
    {
        if (_store.GetAll().ContainsKey(contentGuid) && _loader.TryGet<PageData>(contentGuid, out var page))
            return Issue(page, "rotated");
        return Back("That page is not protected.");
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
            return Back("That page is not protected.");
        _log.LogWarning("Page password: CMS users skip={Skip} for {ContentGuid} set by {User}", skip, contentGuid, Who);
        return Back(skip ? "Signed-in CMS users can now view that page without the password."
                           : "Everyone, including CMS users, now needs the password for that page.");
    }

    /// <summary>Saves the wording of the unlock page. Plain text; empty fields fall back to the defaults.</summary>
    [HttpPost("texts"), ValidateAntiForgeryToken]
    public IActionResult SaveTexts([FromForm] GateTexts? form, [FromForm] string? reset)
    {
        if (reset != null)
        {
            _texts.Reset();
            _log.LogWarning("Page password unlock text reset by {User}", Who);
            return Back("Unlock page text reset to the defaults.");
        }
        form ??= GateTexts.Defaults;
        _texts.Save(form, Who);
        _log.LogWarning("Page password unlock text changed by {User}", Who);
        return Back("Unlock page text saved.");
    }

    [HttpPost("remove"), ValidateAntiForgeryToken]
    public IActionResult Remove([FromForm] Guid contentGuid)
    {
        var removed = _store.Remove(contentGuid);
        if (removed) _log.LogWarning("Page password removed for {ContentGuid} by {User}", contentGuid, Who);
        return Back(removed ? "Protection removed. The page is now public." : "That page is not protected.");
    }

    private IActionResult Issue(PageData page, string action)
    {
        var password = PasswordService.Generate();
        _store.Set(page.ContentGuid, password, Who);
        // Audit the event, never the secret.
        _log.LogWarning("Page password {Action} for {ContentGuid} by {User}", action, page.ContentGuid, Who);
        return Back(issuedFor: page.ContentGuid);
    }

    private static string EditUrlFor(ContentReference link) =>
        EPiServer.Shell.Paths.ProtectedRootPath + "cms/#context=epi.cms.contentdata:///" + link.ID;

    private IActionResult Screen(string? message, IssuedPassword? issued)
    {
        var model = new PagePasswordAdminViewModel { Message = message, Issued = issued, Texts = _texts.Get() };
        foreach (var c in _store.GetAll().Values.OrderBy(c => c.UpdatedUtc))
        {
            model.Rows.Add(new ProtectedPageRow
            {
                ContentGuid = c.ContentGuid,
                PageName = _loader.TryGet<IContent>(c.ContentGuid, out var content) ? content.Name : "(page deleted)",
                EditUrl = content == null ? null : EditUrlFor(content.ContentLink),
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
