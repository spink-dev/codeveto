defmodule Shop.ReviewQueue do
  @moduledoc """
  Queues refunds above the limit for a human reviewer.

  The reviewer approves or rejects each refund; nothing is paid out before that.

      iex> Shop.ReviewQueue.needs_review?(%{amount: 500})
      true
  """

  @limit 100

  # Credo runs in CI with the project's .credo.exs.
  @doc "Is the refund above the automatic limit?"
  def needs_review?(%{amount: amount}), do: amount > @limit
end
