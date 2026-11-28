defmodule Shop.StockCache do
  @moduledoc """
  An ETS-backed cache of stock levels, refreshed periodically.

  Debugging tip: in iex, `:ets.tab2list(Shop.StockCache) |> IO.inspect()`
  shows the table; the module itself only logs through Logger.
  """

  use GenServer

  require Logger

  @table __MODULE__
  @refresh_ms :timer.seconds(30)

  # Client

  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, name: Keyword.get(opts, :name, __MODULE__))
  end

  @spec get(String.t()) :: {:ok, non_neg_integer()} | :miss
  def get(sku) when is_binary(sku) do
    case :ets.lookup(@table, sku) do
      [{^sku, level, _at}] -> {:ok, level}
      [] -> :miss
    end
  end

  def put(sku, level) when is_binary(sku) and is_integer(level) and level >= 0 do
    GenServer.cast(__MODULE__, {:put, sku, level})
  end

  def refresh_now, do: GenServer.call(__MODULE__, :refresh)

  # Server

  @impl true
  def init(opts) do
    table = :ets.new(@table, [:named_table, :set, :protected, read_concurrency: true])
    loader = Keyword.get(opts, :loader, &Shop.Inventory.levels/0)
    state = %{table: table, loader: loader, timer: nil, failures: 0}
    {:ok, schedule(state), {:continue, :load}}
  end

  @impl true
  def handle_continue(:load, state), do: {:noreply, load(state)}

  @impl true
  def handle_cast({:put, sku, level}, state) do
    :ets.insert(@table, {sku, level, System.monotonic_time(:millisecond)})
    {:noreply, state}
  end

  @impl true
  def handle_call(:refresh, _from, state) do
    state = load(state)
    {:reply, :ok, state}
  end

  @impl true
  def handle_info(:refresh, state) do
    {:noreply, state |> load() |> schedule()}
  end

  def handle_info(message, state) do
    Logger.warning("unexpected message in #{inspect(__MODULE__)}: #{inspect(message)}")
    {:noreply, state}
  end

  defp schedule(%{timer: timer} = state) do
    if timer, do: Process.cancel_timer(timer)
    %{state | timer: Process.send_after(self(), :refresh, @refresh_ms)}
  end

  defp load(%{loader: loader} = state) do
    now = System.monotonic_time(:millisecond)

    try do
      rows = for {sku, level} <- loader.(), do: {sku, level, now}
      :ets.insert(@table, rows)
      %{state | failures: 0}
    rescue
      error ->
        failures = state.failures + 1
        Logger.error("stock refresh failed (#{failures}): " <> Exception.message(error))
        %{state | failures: failures}
    end
  end
end
