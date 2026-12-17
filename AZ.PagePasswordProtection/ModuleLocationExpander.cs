using Microsoft.AspNetCore.Mvc.Razor;

namespace AZ.PagePasswordProtection;

/// <summary>Lets the add-on keep its Razor view inside its own assembly: /PagePasswordAdminViews/Views/Index.cshtml.</summary>
public sealed class ModuleLocationExpander : IViewLocationExpander
{
    public IEnumerable<string> ExpandViewLocations(ViewLocationExpanderContext context, IEnumerable<string> viewLocations) =>
        new[] { "/{1}Views/Views/{0}.cshtml" }.Union(viewLocations);

    public void PopulateValues(ViewLocationExpanderContext context) { }
}
