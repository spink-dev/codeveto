defmodule ShopWeb.Plugs.Locale do
  @moduledoc """
  Picks the locale from the `locale` param, the session or `Accept-Language`.

  Only locales listed in the configuration are accepted; the value stays a
  string (Gettext takes strings), so nothing from the request becomes an atom.
  """

  @behaviour Plug

  import Plug.Conn

  @default "en"

  @impl true
  def init(opts) do
    known = Keyword.get(opts, :known, ["en", "de", "fr"])
    %{known: MapSet.new(known), default: Keyword.get(opts, :default, @default)}
  end

  @impl true
  def call(conn, %{known: known, default: default}) do
    locale =
      [
        conn.params["locale"],
        get_session(conn, :locale)
        | accepted(get_req_header(conn, "accept-language"))
      ]
      |> Enum.map(&normalize/1)
      |> Enum.find(default, &MapSet.member?(known, &1))

    Gettext.put_locale(ShopWeb.Gettext, locale)

    conn
    |> put_session(:locale, locale)
    |> assign(:locale, locale)
  end

  defp normalize(nil), do: nil

  defp normalize(value) when is_binary(value) do
    value
    |> String.trim()
    |> String.downcase()
    |> String.split(["-", "_"], parts: 2)
    |> hd()
  end

  @doc false
  def accepted([]), do: []

  def accepted([header | _]) do
    header
    |> String.split(",", trim: true)
    |> Enum.map(&parse_range/1)
    |> Enum.reject(&is_nil/1)
    |> Enum.sort_by(fn {_tag, q} -> q end, :desc)
    |> Enum.map(fn {tag, _q} -> tag end)
  end

  defp parse_range(range) do
    case String.split(String.trim(range), ";q=", parts: 2) do
      [tag] -> {tag, 1.0}
      [tag, q] -> with {value, _} <- Float.parse(q), do: {tag, value}, else: (_ -> nil)
    end
  end
end
