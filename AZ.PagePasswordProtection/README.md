# AZ.PagePasswordProtection (CMS 13)

Shared-password protection for pages (for example client microsites). No login accounts: visitors see a password prompt, enter the
password the editor gave them, and view the page and everything below it.

## Install
1. Reference the project/package from the CMS 13 site. The module self-registers (no `Startup` changes).
2. Make sure the site maps attribute routes (`endpoints.MapControllers()`).
3. Sign in as a CmsAdmin/WebAdmin and open **Page passwords** under the CMS Admin menu (or go to `/page-passwords`).

## Use
- Enter the page ID of the page to protect (for example a client microsite root), click **Generate password**, copy it (shown once), send it to the customer.
- **New password** rotates it and signs out everyone currently unlocked. **Remove** makes the page public again.
- A child page with its own password overrides its parent's.

## Settings (all optional)
`services.AddPagePasswordProtection(o => { o.UnlockDuration = TimeSpan.FromHours(4); o.MaxFailedAttempts = 5; ... });`

## Known limits
- Protects CMS **pages**. Media files (`/globalassets/...`) and the Content Delivery/Graph APIs are not gated.
- Wrong-password throttling is per server instance. Behind a proxy/CDN, configure forwarded headers so the real
  visitor IP is seen, and add WAF rate limiting for multi-instance hosting.
- Page-ID entry is a basic picker; a Dojo page-tree picker would be a later enhancement.

## Viewing a password later
Each password is stored two ways: a one-way hash (used to check visitors) and a copy encrypted with ASP.NET
Data Protection (used only so admins can read it again). The Protected pages table shows it masked; **Show**
reveals it (hides again after 60 seconds) and every reveal is written to the log with the admin's name.
Passwords created before this feature are not recoverable: use **New password**.
On multi-instance hosting, Data Protection keys must be shared across instances (DXP does this for you), or
Show will report "Not available" on instances that cannot decrypt.

## CMS users skip the password
Tick **CMS users skip password** on a protected page and anyone signed in to the CMS with a role in
`EditorBypassRoles` (default CmsEditors, CmsAdmins, WebAdmins, Administrators) can view that page on the live
site without entering the password. Everyone else still needs it. Off by default. Inside the CMS edit and
preview views, signed-in editors never need the password, with or without the tick.
