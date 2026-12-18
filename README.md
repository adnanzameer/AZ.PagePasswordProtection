# AZ.PagePasswordProtection

## Description
[![Platform](https://img.shields.io/badge/Platform-.NET%2010-blue.svg?style=flat)](https://docs.microsoft.com/en-us/dotnet/)
[![Platform](https://img.shields.io/badge/Optimizely-%2013-orange.svg?style=flat)](http://world.optimizely.com/cms/)

This Optimizely CMS add-on lets editors protect any page, for example a client microsite or a customer intranet-style page, with a simple shared password. Visitors see a password prompt instead of the page. Once they enter the password they can view the page and everything below it.

There are no user accounts and no login experience: it is a password field only. A single CMS instance can manage many customer pages, each with its own password, so each customer can only view the pages they have been given the password for.

**How it works**

- Every protected page gets its own auto-generated password. Editors can copy it or rotate it at any time. Passwords are always generated, never typed in by hand.
- A password on a page also protects its child pages. A child page with its own password overrides the parent's.
- Visitors who enter the right password are unlocked for a limited time (8 hours by default). Rotating the password signs everyone out.
- Protected content is never cached by shared caches or indexed by search engines.

## Installation

The command below installs the add-on in your Optimizely CMS 13 project.

```
dotnet add package AZ.PagePasswordProtection
```

The add-on registers itself, so no changes to `Startup` are needed. The site must map attribute routes, which most sites already do:

```csharp
app.UseEndpoints(endpoints =>
{
    endpoints.MapControllers();
    endpoints.MapContent();
});
```

## Usage

Sign in to the CMS as a CmsAdmin, WebAdmin or Administrator and go to **Admin -> Page Passwords** (or open `/page-passwords`).

**Protect a page**

1. Expand the page tree and click **Protect** next to a page.
2. The new password is shown once in a card. Copy it and send it to the customer.
3. The page and everything below it now asks for the password.

<!-- SCREENSHOT: the Page Passwords screen with the page tree. Save as img/page-tree.png, then remove the comment markers.
![Page tree: choose a page to protect](img/page-tree.png)
-->

<!-- SCREENSHOT: the one-time password card after clicking Protect. Save as img/new-password.png.
![New password card](img/new-password.png)
-->

**Manage protected pages**

The **Protected pages** table lists every protected page. The page name links to the page in the CMS edit view.

| Action | What it does |
|---|---|
| **Show / Copy** | Reveals the stored password (hidden again after 60 seconds). Every reveal is written to the log with the admin's name. |
| **New password** | Generates a new password and signs out everyone currently unlocked. |
| **Give own password** | Shown on a child page that inherits its parent's protection. Creates a separate generated password for that child. |
| **CMS users skip password** | Signed-in CMS users can view that page on the live site without the password. Off by default. |
| **Remove** | Removes protection. The page becomes public again. |

<!-- SCREENSHOT: the Protected pages table with Show, New password, CMS users skip password and Remove. Save as img/protected-pages.png.
![Protected pages table](img/protected-pages.png)
-->

**Change the unlock page wording**

Under **Unlock page text** on the same screen, editors can change the heading, intro text, password label, button text, browser tab title and the error messages shown on the password page. The wording applies to every protected page. Plain text only. Leave a field empty to use the default, or click **Reset to defaults**.

<!-- SCREENSHOT: the Unlock page text form. Save as img/unlock-text-settings.png.
![Unlock page text settings](img/unlock-text-settings.png)
-->

<!-- SCREENSHOT: the password prompt visitors see. Save as img/unlock-page.png.
![Password prompt shown to visitors](img/unlock-page.png)
-->

**CMS users and previews**

Inside the CMS edit and preview views, signed-in editors never need the password. On the live site they need it unless **CMS users skip password** is ticked for that page. Roles that count as CMS users are set by `EditorBypassRoles` (default `CmsEditors`, `CmsAdmins`, `WebAdmins`, `Administrators`).

## Settings

All settings are optional.

```csharp
services.AddPagePasswordProtection(o =>
{
    o.UnlockDuration = TimeSpan.FromHours(4);   // how long a visitor stays unlocked (default 8 hours)
    o.MaxFailedAttempts = 5;                    // wrong attempts allowed per visitor and page
    o.FailureWindow = TimeSpan.FromMinutes(15); // window the attempts are counted in
    o.BlockDuration = TimeSpan.FromMinutes(15); // how long the soft block lasts
    o.ManagerRoles = new[] { "CmsAdmins", "WebAdmins", "Administrators" };
    o.EditorBypassRoles = new[] { "CmsEditors", "CmsAdmins", "WebAdmins", "Administrators" };
    o.AuthenticationSchemes = new[] { "your-scheme-name" }; // only if Opti ID is not detected automatically
});
```

## Opti ID and sign-in without Opti ID

The add-on works on sites that use Opti ID and on sites that do not. It has no dependency on an Opti ID package.

Some sites keep their own sign-in as the default and use Opti ID only for the CMS back office. Outside the CMS shell (for example `/page-passwords`, or a preview on the live site) the request is then authenticated with the default scheme, so a user signed in with Opti ID looks anonymous. The add-on handles this itself, so you do **not** need a middleware or path workaround in `Startup`:

- **Admin screen:** access is granted if the user is in `ManagerRoles` under the site's default sign-in, or under Opti ID.
- **CMS users skip the password:** the signed-in user is recognised with either sign-in method.
- **Opti ID not configured:** if Opti ID is registered but not configured (for example on a developer machine) the add-on catches the error, logs one warning and stops trying that scheme. It never breaks the site.
- **Roles:** Opti ID maps to the CMS virtual roles, so the default `CmsAdmins` (managers) and `CmsEditors` (skip password) apply. Change `ManagerRoles` and `EditorBypassRoles` if you use other role names.
- **Scheme name:** Opti ID's scheme is detected automatically. If yours isn't found, name it yourself:

```csharp
services.AddPagePasswordProtection(o => o.AuthenticationSchemes = new[] { "your-scheme-name" });
```

Visitors on the public site never sign in, so the password prompt behaves the same either way.

## Security

- Visitors are checked against a salted PBKDF2-HMAC-SHA256 hash (600,000 iterations) with a constant-time comparison. Generated passwords have about 119 bits of strength.
- A second copy of each password is encrypted with ASP.NET Data Protection, only so admins can read it again with **Show**. Passwords created before this feature cannot be shown. Use **New password** for those.
- The unlock cookie is signed, time-limited, `HttpOnly`, `Secure` and `SameSite=Lax`. Rotating a password invalidates all existing cookies.
- The password is sent in a POST body only, protected by an anti-forgery token and a signed form token. The return address must be a local path.
- Repeated wrong passwords are throttled per visitor and page (5 attempts in 15 minutes, then a 15-minute soft block).
- The prompt page reveals nothing about the page, is never cached, and is not indexed by search engines.
- The password is never written to the log. Creating, rotating, revealing and removing passwords are logged with the admin's name.
- The admin screen is limited to `ManagerRoles`.

## Known limits

- Only CMS **pages** are protected. Media files (for example `/globalassets/...`) and the Content Delivery and Graph APIs are not gated.
- The wrong-password throttle is kept per server instance. Behind a proxy or CDN, configure forwarded headers so the real visitor IP is seen, and add WAF rate limiting for multi-instance hosting.
- On multi-instance hosting, Data Protection keys must be shared across instances (DXP does this for you). Otherwise **Show** reports "Not available" on instances that cannot decrypt.
- Make sure the site is served over HTTPS, because the password is sent from the prompt page.
- The unlock page wording is global, not per page.

## Sandbox App

`AlloySandbox` is an Optimizely CMS 13 Alloy site with the add-on already referenced. Use it to try the add-on and to test new features and fixes.

- The database lives in `AlloySandbox/App_Data` and uses SQL Server LocalDB.
- The sandbox admin account is described in `AlloySandbox/sandbox-credentials.txt`. It is for local use only.
- Open `PagePasswordProtection.sln` in Visual Studio and run the `AlloySandbox` project.

## Contributing

Feel free to submit a pull request if you identify any areas that could be enhanced or improved.

## Feature Requests

If you have new ideas or feature requests that can make this add-on more useful, please open a new issue in the project repository.

## Changelog

[Changelog](CHANGELOG.md)
