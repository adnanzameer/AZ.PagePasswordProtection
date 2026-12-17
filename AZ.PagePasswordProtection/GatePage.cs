using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Http;

namespace AZ.PagePasswordProtection;

/// <summary>The password prompt. Reveals nothing about the page (no title, no customer name).</summary>
public static class GatePage
{
    // The gate response is entirely ours, so it carries its own strict policy.
    public static void ApplySecurityHeaders(HttpResponse r)
    {
        r.Headers["Cache-Control"] = "no-store, private";
        r.Headers["Pragma"] = "no-cache";
        r.Headers["X-Robots-Tag"] = "noindex, nofollow";
        r.Headers["X-Content-Type-Options"] = "nosniff";
        r.Headers["X-Frame-Options"] = "DENY";
        r.Headers["Referrer-Policy"] = "no-referrer";
        r.Headers["Content-Security-Policy"] =
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
    }

    public static string Render(GateTexts t, string ctxToken, string csrfField, string csrfToken, string? error)
    {
        var e = HtmlEncoder.Default;
        var errorHtml = error == null ? "" : $"<p class=\"err\" role=\"alert\">{e.Encode(error)}</p>";
        var introHtml = string.IsNullOrEmpty(t.Intro) ? "" : $"<p class=\"intro\">{e.Encode(t.Intro)}</p>";
        return $@"<!DOCTYPE html>
<html lang=""en""><head><meta charset=""utf-8"">
<meta name=""viewport"" content=""width=device-width,initial-scale=1"">
<meta name=""robots"" content=""noindex,nofollow"">
<title>{e.Encode(t.Title)}</title>
<style>
body{{font-family:system-ui,sans-serif;background:#f5f5f7;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}}
form{{background:#fff;padding:2rem;border-radius:8px;box-shadow:0 2px 12px rgba(0,0,0,.1);width:min(92vw,360px)}}
h1{{font-size:1.25rem;margin:0 0 1rem}}label{{display:block;font-size:.9rem;margin-bottom:.4rem}}
input[type=password]{{width:100%;box-sizing:border-box;padding:.6rem;font-size:1rem;border:1px solid #888;border-radius:4px}}
button{{margin-top:1rem;width:100%;padding:.7rem;font-size:1rem;border:0;border-radius:4px;background:#0037ff;color:#fff;cursor:pointer}}
.intro{{font-size:.9rem;color:#444;margin:0 0 1rem}}
.err{{color:#b00020;font-size:.9rem}}
</style></head><body>
<form method=""post"" action=""/page-password/unlock"">
<h1>{e.Encode(t.Heading)}</h1>{introHtml}{errorHtml}
<label for=""pw"">{e.Encode(t.PasswordLabel)}</label>
<input id=""pw"" name=""password"" type=""password"" autocomplete=""off"" maxlength=""128"" required autofocus>
<input type=""hidden"" name=""ctx"" value=""{e.Encode(ctxToken)}"">
<input type=""hidden"" name=""{e.Encode(csrfField)}"" value=""{e.Encode(csrfToken)}"">
<button type=""submit"">{e.Encode(t.ButtonLabel)}</button>
</form></body></html>";
    }
}
