using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace AZ.PagePasswordProtection;

/// <summary>
/// Progressive friction for wrong passwords: after N failures the visitor is soft-blocked for a while.
/// Keyed by protected page + visitor IP so one customer's guessing cannot lock out another's visitors.
/// State is per server instance; add gateway/WAF rate limiting for hosting with many instances.
/// </summary>
public sealed class AttemptThrottle
{
    private sealed class State { public int Count; public DateTime WindowStart; public DateTime BlockedUntil; }

    private readonly IMemoryCache _cache;
    private readonly PagePasswordOptions _o;
    public AttemptThrottle(IMemoryCache cache, IOptions<PagePasswordOptions> o) { _cache = cache; _o = o.Value; }

    private static string Key(Guid g, string ip) => $"ppp:fail:{g:N}:{ip}";

    public bool IsBlocked(Guid g, string ip, out TimeSpan retryAfter)
    {
        retryAfter = TimeSpan.Zero;
        if (!_cache.TryGetValue(Key(g, ip), out State? s) || s == null) return false;
        lock (s)
        {
            var left = s.BlockedUntil - DateTime.UtcNow;
            if (left <= TimeSpan.Zero) return false;
            retryAfter = left; return true;
        }
    }

    public void RecordFailure(Guid g, string ip)
    {
        var key = Key(g, ip);
        var s = _cache.GetOrCreate(key, e =>
        {
            e.AbsoluteExpirationRelativeToNow = _o.FailureWindow + _o.BlockDuration;
            return new State { WindowStart = DateTime.UtcNow };
        })!;
        lock (s)
        {
            if (DateTime.UtcNow - s.WindowStart > _o.FailureWindow) { s.Count = 0; s.WindowStart = DateTime.UtcNow; }
            if (++s.Count >= _o.MaxFailedAttempts)
            {
                s.BlockedUntil = DateTime.UtcNow + _o.BlockDuration;
                s.Count = 0; s.WindowStart = DateTime.UtcNow;
            }
        }
    }

    public void Reset(Guid g, string ip) => _cache.Remove(Key(g, ip));
}
