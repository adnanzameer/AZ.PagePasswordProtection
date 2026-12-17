# Changelog

## Changes in version 1.0.0
- First release for .NET 10 and Optimizely CMS 13.
- Per-page, auto-generated passwords, inherited by child pages. A child page can have its own password.
- Admin screen under **Admin -> Page Passwords**, built with the CMS's native look: page tree picker, Protected pages table, one-time password card.
- **Show / Copy** for stored passwords (encrypted at rest, every reveal logged), **New password**, **Give own password** (a separate generated password for a child page) and **Remove**.
- **CMS users skip password** option per page.
- Page names in the Protected pages table link to the CMS edit view.
- Editable unlock page wording (heading, intro, labels, button and messages) from the admin screen.
- Actions redirect back to the admin screen, so refreshing the browser never re-submits an action or generates a new password.
- Works with and without Opti ID: the admin screen policy and the CMS-user bypass accept the Opti ID sign-in when it is present.
- PBKDF2 password hashing, signed time-limited unlock cookie, anti-forgery protection, per-visitor attempt throttling, non-cacheable and non-indexable protected responses.
