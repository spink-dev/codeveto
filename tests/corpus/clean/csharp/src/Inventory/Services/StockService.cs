using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace Inventory.Services;

/// <summary>
/// Reads stock levels from the warehouse API and keeps a short-lived cache.
/// </summary>
/// <remarks>
/// Every public member is asynchronous: never block on these calls with
/// <c>.Result</c> or <c>.Wait()</c>, await them instead.
/// </remarks>
public sealed class StockService : IStockService, IAsyncDisposable
{
    private static readonly TimeSpan CacheLifetime = TimeSpan.FromMinutes(2);

    private readonly HttpClient _http;
    private readonly ILogger<StockService> _logger;
    private readonly SemaphoreSlim _refreshGate = new(1, 1);
    private readonly object _cacheLock = new();
    private readonly Dictionary<string, CachedLevel> _cache = new(StringComparer.Ordinal);

    public StockService(HttpClient http, ILogger<StockService> logger)
    {
        _http = http ?? throw new ArgumentNullException(nameof(http));
        _logger = logger;
    }

    public async Task<int> GetLevelAsync(string sku, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sku);

        lock (_cacheLock)
        {
            if (_cache.TryGetValue(sku, out var cached) && cached.ExpiresAt > DateTimeOffset.UtcNow)
            {
                return cached.Level;
            }
        }

        var level = await FetchLevelAsync(sku, cancellationToken).ConfigureAwait(false);

        lock (_cacheLock)
        {
            _cache[sku] = new CachedLevel(level, DateTimeOffset.UtcNow + CacheLifetime);
        }

        return level;
    }

    public async Task<IReadOnlyDictionary<string, int>> GetLevelsAsync(
        IEnumerable<string> skus,
        CancellationToken cancellationToken = default)
    {
        var distinct = skus.Distinct(StringComparer.Ordinal).ToArray();
        var lookups = distinct.Select(sku => GetLevelAsync(sku, cancellationToken)).ToArray();

        await Task.WhenAll(lookups).ConfigureAwait(false);

        // Every task has completed here, so reading Result does not block.
        var levels = new Dictionary<string, int>(distinct.Length, StringComparer.Ordinal);
        for (var i = 0; i < distinct.Length; i++)
        {
            levels[distinct[i]] = lookups[i].Result;
        }

        return levels;
    }

    public async Task RefreshAllAsync(CancellationToken cancellationToken)
    {
        if (!await _refreshGate.WaitAsync(TimeSpan.Zero, cancellationToken).ConfigureAwait(false))
        {
            _logger.LogDebug("Refresh already running; skipping");
            return;
        }

        try
        {
            string[] keys;
            lock (_cacheLock)
            {
                keys = _cache.Keys.ToArray();
            }

            foreach (var sku in keys)
            {
                try
                {
                    var level = await FetchLevelAsync(sku, cancellationToken).ConfigureAwait(false);
                    lock (_cacheLock)
                    {
                        _cache[sku] = new CachedLevel(level, DateTimeOffset.UtcNow + CacheLifetime);
                    }
                }
                catch (HttpRequestException ex)
                {
                    _logger.LogWarning(ex, "Could not refresh stock for {Sku}", sku);
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        finally
        {
            _refreshGate.Release();
        }
    }

    public ValueTask DisposeAsync()
    {
        _refreshGate.Dispose();
        return ValueTask.CompletedTask;
    }

    private async Task<int> FetchLevelAsync(string sku, CancellationToken cancellationToken)
    {
        var uri = $"/api/stock/{Uri.EscapeDataString(sku)}";
        var reply = await _http
            .GetFromJsonAsync<StockReply>(uri, cancellationToken)
            .ConfigureAwait(false);

        if (reply is null)
        {
            throw new InvalidOperationException($"Empty stock reply for {sku}.");
        }

        return reply.Level;
    }

    private sealed record CachedLevel(int Level, DateTimeOffset ExpiresAt);

    private sealed record StockReply(string Sku, int Level);
}

public interface IStockService
{
    Task<int> GetLevelAsync(string sku, CancellationToken cancellationToken = default);

    Task<IReadOnlyDictionary<string, int>> GetLevelsAsync(
        IEnumerable<string> skus,
        CancellationToken cancellationToken = default);
}
