defmodule ShopWeb.ProductController do
  use ShopWeb, :controller

  require Logger

  alias Shop.Catalog

  action_fallback ShopWeb.FallbackController

  @export_formats %{"csv" => :csv, "json" => :json}

  def index(conn, params) do
    listing = Catalog.list_products(params)

    conn
    |> put_resp_header("x-total-count", Integer.to_string(listing.total))
    |> render(:index, products: listing.entries, page: listing.page)
  end

  def show(conn, %{"sku" => sku}) do
    with {:ok, product} <- Catalog.fetch_product(sku) do
      render(conn, :show, product: product)
    end
  end

  def create(conn, %{"product" => product_params}) do
    case Catalog.create_product(product_params) do
      {:ok, product} ->
        Logger.info("product created", sku: product.sku)

        conn
        |> put_status(:created)
        |> put_resp_header("location", ~p"/api/products/#{product.sku}")
        |> render(:show, product: product)

      {:error, %Ecto.Changeset{} = changeset} ->
        Logger.debug(fn -> "invalid product: #{inspect(changeset.errors)}" end)
        {:error, changeset}
    end
  end

  def export(conn, %{"format" => format} = params) do
    case Map.fetch(@export_formats, format) do
      {:ok, kind} ->
        listing = Catalog.list_products(Map.put(params, "size", "100"))
        send_export(conn, kind, listing.entries)

      :error ->
        conn
        |> put_status(:bad_request)
        |> json(%{error: "unsupported format", allowed: Map.keys(@export_formats)})
    end
  end

  defp send_export(conn, :json, products) do
    json(conn, %{products: Enum.map(products, &Map.take(&1, [:sku, :name, :price_cents]))})
  end

  defp send_export(conn, :csv, products) do
    rows =
      products
      |> Enum.map(fn p -> [p.sku, csv_cell(p.name), Integer.to_string(p.price_cents)] end)
      |> Enum.map_join("\n", &Enum.join(&1, ","))

    conn
    |> put_resp_content_type("text/csv")
    |> put_resp_header("content-disposition", ~s(attachment; filename="products.csv"))
    |> send_resp(200, "sku,name,price_cents\n" <> rows <> "\n")
  end

  defp csv_cell(text) do
    if String.contains?(text, [",", "\"", "\n"]) do
      ~s(") <> String.replace(text, ~s("), ~s("")) <> ~s(")
    else
      text
    end
  end
end
