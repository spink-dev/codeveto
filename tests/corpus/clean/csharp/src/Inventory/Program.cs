using System;
using System.CommandLine;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Inventory.Infrastructure;
using Inventory.Services;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Inventory;

internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        using var host = Host.CreateDefaultBuilder(args)
            .ConfigureServices(services =>
            {
                services.AddHttpClient<IStockService, StockService>(client =>
                {
                    client.BaseAddress = new Uri("https://warehouse.example.com");
                    client.Timeout = TimeSpan.FromSeconds(10);
                });
                services.AddSingleton(_ => ReadOnlyLedger.Import("ledger.json"));
            })
            .Build();

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        var skuArgument = new Argument<string[]>("sku", "One or more stock keeping units.");
        var root = new RootCommand("Show stock levels.") { skuArgument };
        root.SetHandler(
            async skus =>
            {
                var stock = host.Services.GetRequiredService<IStockService>();
                var levels = await stock.GetLevelsAsync(skus, cts.Token);
                foreach (var (sku, level) in levels.OrderBy(pair => pair.Key, StringComparer.Ordinal))
                {
                    Console.WriteLine($"{sku,-16} {level,6}");
                }
            },
            skuArgument);

        try
        {
            return await root.InvokeAsync(args);
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested)
        {
            Console.Error.WriteLine("Cancelled.");
            return 130;
        }
        catch (Exception ex)
        {
            var logger = host.Services.GetRequiredService<ILogger<StockService>>();
            logger.LogError(ex, "Unhandled error");
            return 1;
        }
    }
}

/// <summary>Reconciles the ledger against the warehouse on a schedule.</summary>
internal sealed class ReconcileWorker : BackgroundService
{
    private readonly IStockService _stock;
    private readonly ReadOnlyLedger _ledger;
    private readonly ILogger<ReconcileWorker> _logger;

    public ReconcileWorker(IStockService stock, ReadOnlyLedger ledger, ILogger<ReconcileWorker> logger)
    {
        _stock = stock;
        _ledger = ledger;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(5));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            var skus = _ledger.Select(m => m.Sku).Distinct(StringComparer.Ordinal).ToArray();
            var levels = await _stock.GetLevelsAsync(skus, stoppingToken);
            foreach (var sku in skus)
            {
                var expected = _ledger.Where(m => m.Sku == sku).Sum(m => m.Delta);
                if (levels.TryGetValue(sku, out var actual) && actual != expected)
                {
                    _logger.LogWarning(
                        "Stock for {Sku} is {Actual}, the ledger says {Expected}",
                        sku,
                        actual,
                        expected);
                }
            }
        }
    }
}
