defmodule Shop.Catalog do
  @moduledoc """
  Products and their prices.

  Sort keys and filters arrive as strings from the web layer. They are mapped
  to atoms through the fixed tables below, never with `String.to_atom/1`, so a
  client cannot grow the atom table.
  """

  import Ecto.Query, warn: false

  alias Shop.Catalog.Product
  alias Shop.Repo

  @sort_fields %{"name" => :name, "price" => :price_cents, "updated" => :updated_at}
  @directions %{"asc" => :asc, "desc" => :desc}
  @max_page_size 100

  @type listing :: %{entries: [Product.t()], page: pos_integer(), total: non_neg_integer()}

  @doc "Lists products with paging, sorting and an optional name filter."
  @spec list_products(map()) :: listing()
  def list_products(params \\ %{}) do
    page = params |> Map.get("page", "1") |> to_positive(1)
    size = params |> Map.get("size", "20") |> to_positive(20) |> min(@max_page_size)
    field = Map.get(@sort_fields, Map.get(params, "sort"), :name)
    direction = Map.get(@directions, Map.get(params, "dir"), :asc)

    query =
      Product
      |> where([p], p.active == true)
      |> filter_name(Map.get(params, "q"))

    entries =
      query
      |> order_by([p], [{^direction, field(p, ^field)}, asc: p.id])
      |> limit(^size)
      |> offset(^((page - 1) * size))
      |> Repo.all()

    %{entries: entries, page: page, total: Repo.aggregate(query, :count)}
  end

  defp filter_name(query, nil), do: query
  defp filter_name(query, ""), do: query

  defp filter_name(query, text) when is_binary(text) do
    pattern = "%" <> String.replace(text, ~r/[\\%_]/, "\\\\\\0") <> "%"
    where(query, [p], ilike(p.name, ^pattern))
  end

  defp to_positive(value, default) when is_binary(value) do
    case Integer.parse(value) do
      {n, ""} when n > 0 -> n
      _ -> default
    end
  end

  defp to_positive(_value, default), do: default

  @doc "Fetches a product by its SKU."
  @spec fetch_product(String.t()) :: {:ok, Product.t()} | {:error, :not_found}
  def fetch_product(sku) when is_binary(sku) do
    case Repo.get_by(Product, sku: String.upcase(sku)) do
      nil -> {:error, :not_found}
      product -> {:ok, product}
    end
  end

  @doc "Creates a product from form params."
  def create_product(attrs) do
    %Product{}
    |> Product.changeset(attrs)
    |> Repo.insert()
  end

  @doc "Changes a price and records the old one."
  def reprice(%Product{} = product, new_price_cents) when new_price_cents >= 0 do
    Ecto.Multi.new()
    |> Ecto.Multi.update(:product, Product.price_changeset(product, new_price_cents))
    |> Ecto.Multi.insert(:history, fn %{product: updated} ->
      Shop.Catalog.PriceChange.new(updated, product.price_cents)
    end)
    |> Repo.transaction()
    |> case do
      {:ok, %{product: updated}} -> {:ok, updated}
      {:error, _step, changeset, _changes} -> {:error, changeset}
    end
  end

  @doc """
  Converts a known status string. Unknown values stay `:error` instead of
  becoming new atoms.
  """
  def parse_status(status) when status in ["draft", "active", "retired"],
    do: {:ok, String.to_existing_atom(status)}

  def parse_status(_status), do: :error
end
