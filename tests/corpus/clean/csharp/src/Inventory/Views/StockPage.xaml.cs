using System;
using System.ComponentModel;
using System.Threading;
using System.Threading.Tasks;
using Inventory.Services;
using Microsoft.Maui.Controls;

namespace Inventory.Views;

public partial class StockPage : ContentPage
{
    private readonly IStockService _stock;
    private readonly IDispatcherTimer _timer;
    private CancellationTokenSource? _loadCts;

    public StockPage(IStockService stock)
    {
        InitializeComponent();
        _stock = stock;
        _timer = Dispatcher.CreateTimer();
        _timer.Interval = TimeSpan.FromSeconds(30);
        _timer.Tick += OnTimerTick;
        SkuEntry.TextChanged += OnSkuTextChanged;
    }

    protected override async void OnAppearing()
    {
        base.OnAppearing();
        _timer.Start();
        await ReloadAsync();
    }

    protected override void OnDisappearing()
    {
        _timer.Stop();
        _loadCts?.Cancel();
        base.OnDisappearing();
    }

    private async void OnTimerTick(object? sender, EventArgs e)
    {
        await ReloadAsync();
    }

    private async void OnSkuTextChanged(object sender, TextChangedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(e.NewTextValue))
        {
            LevelLabel.Text = string.Empty;
            return;
        }

        await ReloadAsync();
    }

    private async void OnRefreshClicked(object sender, EventArgs e)
    {
        RefreshButton.IsEnabled = false;
        try
        {
            await ReloadAsync();
        }
        finally
        {
            RefreshButton.IsEnabled = true;
        }
    }

    private async Task ReloadAsync()
    {
        _loadCts?.Cancel();
        _loadCts = new CancellationTokenSource();
        var token = _loadCts.Token;

        var sku = SkuEntry.Text;
        if (string.IsNullOrWhiteSpace(sku))
        {
            return;
        }

        try
        {
            var level = await _stock.GetLevelAsync(sku, token);
            LevelLabel.Text = $"{sku}: {level} in stock";
            StatusLabel.Text = level == 0 ? "Out of stock" : string.Empty;
        }
        catch (OperationCanceledException)
        {
            // A newer reload replaced this one.
        }
        catch (Exception ex)
        {
            StatusLabel.Text = "Could not load the stock level.";
            await DisplayAlert("Stock", ex.Message, "OK");
        }
    }

    protected override void OnPropertyChanged(string? propertyName = null)
    {
        base.OnPropertyChanged(propertyName);
        if (propertyName == nameof(IsBusy))
        {
            Spinner.IsRunning = IsBusy;
        }
    }

    private void OnBindingContextChanged(object? sender, PropertyChangedEventArgs e)
    {
        // The page has no view model of its own; nothing to rebind.
    }
}
