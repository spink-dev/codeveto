"""Examples for the elixir pack."""

from codeveto.rules.base import bad, good

EXAMPLES = {
    "elixir/string-to-atom": [
        bad(
            "lib/shop_web/controllers/report_controller.ex",
            "defmodule ShopWeb.ReportController do\n"
            "  use ShopWeb, :controller\n"
            "\n"
            '  def show(conn, params) do\n'
            '    format = String.to_atom(params["format"])  # expect\n'
            "    render(conn, :show, report: Reports.build(format))\n"
            "  end\n"
            "end\n",
            note="Every new format value a client sends adds an atom that is never freed.",
        ),
        bad(
            "lib/shop_web/live/filter_live.ex",
            "defmodule ShopWeb.FilterLive do\n"
            "  use ShopWeb, :live_view\n"
            "\n"
            '  def handle_event("sort", params, socket) do\n'
            "    key =\n"
            '      params["key"]\n'
            "      |> String.to_atom()  # expect\n"
            "\n"
            "    {:noreply, assign(socket, sort: key)}\n"
            "  end\n"
            "end\n",
            note="A pipeline written one stage per line is followed back to params.",
        ),
        bad(
            "lib/shop/importer.ex",
            "defmodule Shop.Importer do\n"
            "  def row_to_map(header, row) do\n"
            "    header\n"
            "    |> Enum.map(&String.to_atom/1)  # expect\n"
            "    |> Enum.zip(row)\n"
            "    |> Map.new()\n"
            "  end\n"
            "end\n",
            note="Values from an uploaded file, not params: reported as a warning.",
        ),
        good(
            "lib/shop_web/controllers/report_controller.ex",
            "defmodule ShopWeb.ReportController do\n"
            "  use ShopWeb, :controller\n"
            "\n"
            '  @formats %{"csv" => :csv, "pdf" => :pdf}\n'
            "\n"
            "  # Not String.to_atom(params[\"format\"]): the atom table is finite.\n"
            '  def show(conn, %{"format" => format}) do\n'
            "    case Map.fetch(@formats, format) do\n"
            "      {:ok, kind} -> render(conn, :show, report: Reports.build(kind))\n"
            "      :error -> send_resp(conn, 400, \"unknown format\")\n"
            "    end\n"
            "  end\n"
            "\n"
            "  def kind(name), do: String.to_existing_atom(name)\n"
            "end\n",
            note="An explicit mapping and to_existing_atom; the comment only mentions the call.",
        ),
        good(
            "lib/shop/schema.ex",
            "defmodule Shop.Schema do\n"
            '  @default String.to_atom("inserted_at")\n'
            "  def default_field, do: @default\n"
            "end\n",
            note="A literal argument makes one known atom.",
        ),
        good(
            "test/shop/importer_test.exs",
            "defmodule Shop.ImporterTest do\n"
            "  use ExUnit.Case\n"
            "\n"
            "  test \"keys\" do\n"
            '    assert String.to_atom("sku") == :sku\n'
            "    assert Enum.map([\"a\"], &String.to_atom/1) == [:a]\n"
            "  end\n"
            "end\n",
            note="Test code is not reported.",
        ),
    ],
    "elixir/io-inspect": [
        bad(
            "lib/shop/orders.ex",
            "defmodule Shop.Orders do\n"
            "  def place(attrs) do\n"
            "    attrs\n"
            "    |> Order.changeset()\n"
            "    |> IO.inspect(label: \"changeset\")  # expect\n"
            "    |> Repo.insert()\n"
            "  end\n"
            "end\n",
            note="Print debugging left in a pipeline.",
        ),
        bad(
            "lib/shop_web/controllers/session_controller.ex",
            "defmodule ShopWeb.SessionController do\n"
            "  use ShopWeb, :controller\n"
            "\n"
            "  def create(conn, params) do\n"
            "    IO.inspect(params)  # expect\n"
            "    Accounts.login(conn, params)\n"
            "  end\n"
            "end\n",
            note="Prints passwords from the login form to standard output.",
        ),
        good(
            "lib/shop/orders.ex",
            "defmodule Shop.Orders do\n"
            "  require Logger\n"
            "\n"
            "  @doc \"\"\"\n"
            "  Places an order. Use `IO.inspect/2` in iex to look at the result.\n"
            "  \"\"\"\n"
            "  def place(attrs) do\n"
            "    Logger.debug(\"placing order\")\n"
            "    attrs |> Order.changeset() |> Repo.insert()\n"
            "  end\n"
            "end\n",
            note="Logger instead, and a docstring that mentions IO.inspect.",
        ),
        good(
            "test/shop/orders_test.exs",
            "defmodule Shop.OrdersTest do\n"
            "  use Shop.DataCase\n"
            "\n"
            "  test \"place\" do\n"
            "    {:ok, order} = Shop.Orders.place(%{sku: \"A1\"}) |> IO.inspect()\n"
            "    assert order.sku == \"A1\"\n"
            "  end\n"
            "end\n",
            note="Test code is not reported.",
        ),
    ],
}
