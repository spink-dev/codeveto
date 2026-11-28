defmodule Shop.Orders do
  @moduledoc """
  Orders through Ecto with bound parameters.

  Never: `Repo.query!("SELECT * FROM orders WHERE name = '\#{name}'")`.
  """

  alias Shop.Repo

  @table "orders"

  def by_name(name) do
    Repo.query!("SELECT * FROM orders WHERE name = $1", [name])
  end

  def count do
    Repo.query!("SELECT COUNT(*) FROM #{@table}")
  end

  def archive(dir) do
    System.cmd("tar", ["czf", Path.join(dir, "orders.tgz"), "data/orders"])
  end

  def decode(bin), do: :erlang.binary_to_term(bin, [:safe])

  def reset_token, do: :crypto.strong_rand_bytes(16) |> Base.url_encode64()

  def etag(body), do: :crypto.hash(:md5, body) |> Base.encode16()

  def fetch(url) do
    :httpc.request(:get, {String.to_charlist(url), []}, [ssl: [verify: :verify_peer]], [])
  end
end
