using EPiServer.Data.Dynamic;
using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Caching.Memory;

namespace AZ.PagePasswordProtection;

/// <summary>Persists credentials in the CMS Dynamic Data Store, with a short cache so page requests stay cheap.</summary>
public sealed class CredentialStore
{
    private const string CacheKey = "AZ.PagePasswordProtection.Credentials";
    // Short on purpose: on multi-instance hosting a rotation or removal reaches other nodes within this time.
    private static readonly TimeSpan CacheTtl = TimeSpan.FromSeconds(30);
    private readonly object _writeLock = new();
    private readonly IMemoryCache _cache;
    private readonly IDataProtector _passwordProtector;

    public CredentialStore(IMemoryCache cache, IDataProtectionProvider dp)
    {
        _cache = cache;
        _passwordProtector = dp.CreateProtector("AZ.PagePasswordProtection.StoredPassword.v1");
    }

    private static DynamicDataStore Store =>
        DynamicDataStoreFactory.Instance.GetStore(typeof(PageCredential))
        ?? DynamicDataStoreFactory.Instance.CreateStore(typeof(PageCredential));

    public IReadOnlyDictionary<Guid, PageCredential> GetAll() =>
        _cache.GetOrCreate(CacheKey, e =>
        {
            e.AbsoluteExpirationRelativeToNow = CacheTtl;
            return (IReadOnlyDictionary<Guid, PageCredential>)Store.Items<PageCredential>().ToList()
                .GroupBy(c => c.ContentGuid).ToDictionary(g => g.Key, g => g.First());
        })!;

    public void Set(Guid contentGuid, string password, string updatedBy)
    {
        var (hash, salt, iterations) = PasswordService.Hash(password);
        lock (_writeLock)
        {
            var existing = Store.Items<PageCredential>().ToList().FirstOrDefault(c => c.ContentGuid == contentGuid);
            var cred = existing ?? new PageCredential { ContentGuid = contentGuid };
            cred.Hash = hash; cred.Salt = salt; cred.Iterations = iterations;
            cred.EncryptedPassword = _passwordProtector.Protect(password);
            cred.Version = (existing?.Version ?? 0) + 1;
            cred.UpdatedUtc = DateTime.UtcNow; cred.UpdatedBy = updatedBy;
            Store.Save(cred);
            _cache.Remove(CacheKey);
        }
    }

    /// <summary>Null when the password predates stored copies, or the encryption key has changed since.</summary>
    public string? RevealPassword(PageCredential cred)
    {
        if (string.IsNullOrEmpty(cred.EncryptedPassword)) return null;
        try { return _passwordProtector.Unprotect(cred.EncryptedPassword); }
        catch (CryptographicException) { return null; }
    }

    public bool SetSkipForCmsUsers(Guid contentGuid, bool skip, string updatedBy)
    {
        lock (_writeLock)
        {
            var existing = Store.Items<PageCredential>().ToList().FirstOrDefault(c => c.ContentGuid == contentGuid);
            if (existing == null) return false;
            existing.SkipForCmsUsers = skip;
            existing.UpdatedUtc = DateTime.UtcNow; existing.UpdatedBy = updatedBy;
            Store.Save(existing);
            _cache.Remove(CacheKey);
            return true;
        }
    }

    public bool Remove(Guid contentGuid)
    {
        lock (_writeLock)
        {
            var existing = Store.Items<PageCredential>().ToList().FirstOrDefault(c => c.ContentGuid == contentGuid);
            if (existing == null) return false;
            Store.Delete(existing.Id);
            _cache.Remove(CacheKey);
            return true;
        }
    }
}
