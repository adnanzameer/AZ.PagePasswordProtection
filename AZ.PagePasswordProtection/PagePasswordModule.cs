using EPiServer.Framework;
using EPiServer.Framework.Initialization;
using EPiServer.ServiceLocation;
using EPiServer.Shell.Navigation;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Razor;
using Microsoft.Extensions.Options;

namespace AZ.PagePasswordProtection;

/// <summary>Wires the add-on in automatically; the host site needs no code changes.</summary>
[InitializableModule]
[ModuleDependency(typeof(EPiServer.Web.InitializationModule))]
public sealed class PagePasswordModule : IConfigurableModule
{
    public void ConfigureContainer(ServiceConfigurationContext context) => context.Services.AddPagePasswordProtection();
    public void Initialize(InitializationEngine context) { }
    public void Uninitialize(InitializationEngine context) { }
}

public static class PagePasswordServiceExtensions
{
    public static IServiceCollection AddPagePasswordProtection(this IServiceCollection services,
        Action<PagePasswordOptions>? configure = null)
    {
        if (configure != null) services.Configure(configure);
        if (services.Any(d => d.ServiceType == typeof(GateAccessService))) return services; // idempotent

        services.AddMemoryCache();
        services.AddDataProtection();
        services.AddAntiforgery();
        services.AddOptions<PagePasswordOptions>();
        services.AddSingleton<CredentialStore>();
        services.AddSingleton<GateTextStore>();
        services.AddSingleton<AttemptThrottle>();
        services.AddScoped<GateAccessService>();
        services.AddMvcCore().AddApplicationPart(typeof(PagePasswordModule).Assembly);
        services.Configure<MvcOptions>(o => o.Filters.Add<PagePasswordFilter>());

        // The admin screen is guarded by a named policy. Its handler accepts the site's sign-in and Opti ID, so the screen
        // works whether or not Opti ID is the default scheme outside the CMS shell.
        services.AddAuthorization();
        services.AddHttpContextAccessor();
        services.AddSingleton<IAuthorizationHandler, ManagerHandler>();
        services.AddOptions<AuthorizationOptions>().Configure(auth =>
            auth.AddPolicy(Constants.PolicyName, p => p.AddRequirements(new ManagerRequirement())));

        services.Configure<RazorViewEngineOptions>(o =>
        {
            if (!o.ViewLocationExpanders.Any(v => v is ModuleLocationExpander))
                o.ViewLocationExpanders.Add(new ModuleLocationExpander());
        });
        return services;
    }
}

/// <summary>Adds "Page passwords" under CMS Admin, visible only to people the policy allows.</summary>
[MenuProvider]
public sealed class PagePasswordMenuProvider : IMenuProvider
{
    public IEnumerable<MenuItem> GetMenuItems() => new MenuItem[]
    {
        new UrlMenuItem("Page Passwords", MenuPaths.Global + "/cms/admin/pagepasswords", "/page-passwords")
        {
            SortIndex = 100,
            AuthorizationPolicy = Constants.PolicyName
        }
    };
}
