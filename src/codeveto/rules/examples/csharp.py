"""Examples for the csharp pack."""

from codeveto.rules.base import bad, good

EXAMPLES = {
    "csharp/async-void": [
        bad(
            "src/Shop/Services/CartService.cs",
            "public sealed class CartService\n"
            "{\n"
            "    public async void RefreshAsync()  // expect\n"
            "    {\n"
            "        await _store.ReloadAsync();\n"
            "    }\n"
            "}\n",
            note="Callers cannot await it, and an exception after the await crashes the process.",
        ),
        bad(
            "src/Shop/Jobs/Warmup.cs",
            "internal static class Warmup\n"
            "{\n"
            "    private static async void Prime<T>(Cache<T> cache)  // expect\n"
            "    {\n"
            "        await cache.FillAsync();\n"
            "    }\n"
            "}\n",
            note="A generic method with the modifiers before async.",
        ),
        good(
            "src/Shop/Views/CartPage.xaml.cs",
            "public partial class CartPage\n"
            "{\n"
            "    private async void OnCheckoutClicked(object sender, EventArgs e)\n"
            "    {\n"
            "        await _viewModel.CheckoutAsync();\n"
            "    }\n"
            "\n"
            "    protected override async void OnAppearing()\n"
            "    {\n"
            "        await _viewModel.LoadAsync();\n"
            "    }\n"
            "}\n",
            note="An event handler and an override: the signature is imposed.",
        ),
        good(
            "src/Shop/Services/CartService.cs",
            "public sealed class CartService\n"
            "{\n"
            "    // Never write `async void Refresh()`: return a Task.\n"
            "    public async Task RefreshAsync()\n"
            "    {\n"
            '        _log.Info("async void is avoided here");\n'
            "        await _store.ReloadAsync();\n"
            "    }\n"
            "}\n",
            note="Only a comment and a string mention async void.",
        ),
    ],
    "csharp/blocking-wait": [
        bad(
            "src/Shop/Services/PriceClient.cs",
            "public sealed class PriceClient\n"
            "{\n"
            "    public decimal GetPrice(string sku)\n"
            "    {\n"
            '        var body = _http.GetStringAsync($"/prices/{sku}").Result;  // expect\n'
            "        return decimal.Parse(body);\n"
            "    }\n"
            "}\n",
        ),
        bad(
            "src/Shop/Startup/Migrations.cs",
            "public static class Migrations\n"
            "{\n"
            "    public static void Apply(AppDbContext db)\n"
            "    {\n"
            "        db.Database\n"
            "            .MigrateAsync()\n"
            "            .GetAwaiter()  // expect\n"
            "            .GetResult();\n"
            "        var seedTask = Task.Run(() => Seed(db));\n"
            "        seedTask.Wait();  // expect\n"
            "    }\n"
            "}\n",
            note="A call chain over several lines, and Wait on a task variable.",
        ),
        good(
            "src/Shop/Services/PriceClient.cs",
            "public sealed class PriceClient\n"
            "{\n"
            "    public async Task<decimal> GetPriceAsync(string sku)\n"
            "    {\n"
            '        var body = await _http.GetStringAsync($"/prices/{sku}");\n'
            "        var tasks = new[] { LoadA(), LoadB() };\n"
            "        await Task.WhenAll(tasks);\n"
            "        var first = tasks[0].Result;\n"
            "        return decimal.Parse(body) + first;\n"
            "    }\n"
            "}\n",
            note="Awaited calls; .Result on a task that already completed.",
        ),
        good(
            "src/Shop/Infrastructure/Throttle.cs",
            "public sealed class Throttle\n"
            "{\n"
            "    private readonly SemaphoreSlim _gate = new(4);\n"
            "\n"
            "    public void Enter()\n"
            "    {\n"
            "        _gate.Wait();\n"
            '        Log("GetAsync().Result would deadlock here");\n'
            "    }\n"
            "}\n",
            note="Wait on a semaphore, and the pattern only in a string.",
        ),
        good(
            "tests/Shop.Tests/PriceClientTests.cs",
            "public class PriceClientTests\n"
            "{\n"
            "    [Fact]\n"
            "    public void Reads_price()\n"
            "    {\n"
            '        Assert.Equal(3m, _client.GetPriceAsync("a").Result);\n'
            "    }\n"
            "}\n",
            note="Test files are not reported.",
        ),
    ],
    "csharp/empty-catch": [
        bad(
            "src/Shop/Services/Telemetry.cs",
            "public static class Telemetry\n"
            "{\n"
            "    public static void Send(Event e)\n"
            "    {\n"
            "        try\n"
            "        {\n"
            "            _client.Post(e);\n"
            "        }\n"
            "        catch (Exception) { }  // expect\n"
            "    }\n"
            "}\n",
        ),
        bad(
            "src/Shop/Services/Settings.cs",
            "public static class Settings\n"
            "{\n"
            "    public static string? Read(string path)\n"
            "    {\n"
            "        try { return File.ReadAllText(path); }\n"
            "        catch  // expect\n"
            "        {\n"
            "        }\n"
            "        return null;\n"
            "    }\n"
            "}\n",
            note="A general catch clause with its braces on their own lines.",
        ),
        good(
            "src/Shop/Services/Settings.cs",
            "public static class Settings\n"
            "{\n"
            "    public static string? Read(string path)\n"
            "    {\n"
            "        try { return File.ReadAllText(path); }\n"
            "        catch (FileNotFoundException)\n"
            "        {\n"
            "            // A missing file means defaults.\n"
            "        }\n"
            "        catch (IOException ex) { _log.Warn(ex); }\n"
            "        return null;\n"
            "    }\n"
            "}\n",
            note="A comment documents the ignore; the other catch handles it.",
        ),
        good(
            "src/Shop/Workers/Pump.cs",
            "public sealed class Pump\n"
            "{\n"
            "    public async Task RunAsync(CancellationToken ct)\n"
            "    {\n"
            "        try { await LoopAsync(ct); }\n"
            "        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }\n"
            '        _log.Info("catch { } is not used");\n'
            "    }\n"
            "}\n",
            note="A when filter already chose what to swallow; the string is not code.",
        ),
    ],
    "csharp/lock-on-this": [
        bad(
            "src/Shop/Infrastructure/Counter.cs",
            "public sealed class Counter\n"
            "{\n"
            "    private int _value;\n"
            "\n"
            "    public void Increment()\n"
            "    {\n"
            "        lock (this)  // expect\n"
            "        {\n"
            "            _value++;\n"
            "        }\n"
            "    }\n"
            "}\n",
        ),
        bad(
            "src/Shop/Infrastructure/Registry.cs",
            "public static class Registry\n"
            "{\n"
            "    public static void Add(string key)\n"
            "    {\n"
            "        lock (typeof(Registry)) { Items.Add(key); }  // expect\n"
            '        lock ("registry") { Count++; }  // expect\n'
            "    }\n"
            "}\n",
            note="A Type object and an interned string literal.",
        ),
        good(
            "src/Shop/Infrastructure/Counter.cs",
            "public sealed class Counter\n"
            "{\n"
            "    private readonly object _gate = new();\n"
            "    private int _value;\n"
            "\n"
            "    public void Increment()\n"
            "    {\n"
            "        lock (_gate) { _value++; }\n"
            "    }\n"
            "}\n",
        ),
        good(
            "src/Shop/Infrastructure/Registry.cs",
            "public static class Registry\n"
            "{\n"
            "    private static readonly Lock Gate = new();\n"
            "\n"
            "    public static void Add(string key)\n"
            "    {\n"
            "        // Do not lock (this) or lock (typeof(Registry)) here.\n"
            "        lock (Gate) { Items.Add(key); }\n"
            "    }\n"
            "}\n",
            note="A System.Threading.Lock field; the bad forms only in a comment.",
        ),
    ],
    "csharp/not-implemented": [
        bad(
            "src/Shop/Payments/StripeGateway.cs",
            "public sealed class StripeGateway : IPaymentGateway\n"
            "{\n"
            "    public Task RefundAsync(string chargeId)\n"
            "    {\n"
            "        throw new NotImplementedException();  // expect\n"
            "    }\n"
            "}\n",
        ),
        bad(
            "src/Shop/Payments/LedgerView.cs",
            "public sealed class LedgerView : IReadOnlyList<Entry>\n"
            "{\n"
            "    public int Count => throw new System.NotImplementedException();  // expect\n"
            "}\n",
            note="An expression-bodied member.",
        ),
        good(
            "src/Shop/Payments/LedgerView.cs",
            "public sealed class LedgerView : ICollection<Entry>\n"
            "{\n"
            "    public bool IsReadOnly => true;\n"
            "\n"
            '    public void Add(Entry item) => throw new NotSupportedException("read-only");\n'
            "}\n",
            note="NotSupportedException states that the member is unsupported by design.",
        ),
        good(
            "tests/Shop.Tests/Fakes/FakeGatewayTests.cs",
            "public sealed class FakeGateway : IPaymentGateway\n"
            "{\n"
            "    public Task RefundAsync(string chargeId) => throw new NotImplementedException();\n"
            "}\n",
            note="Test files are not reported.",
        ),
    ],
}
