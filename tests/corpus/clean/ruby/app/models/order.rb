# frozen_string_literal: true

class Order < ApplicationRecord
  class AlreadyShipped < StandardError; end

  STATES = %w[open paid shipped cancelled].freeze

  belongs_to :user
  belongs_to :shipping_address, class_name: "Address", optional: true
  belongs_to :billing_address, class_name: "Address", optional: true
  has_many :lines, class_name: "OrderLine", dependent: :destroy, inverse_of: :order

  accepts_nested_attributes_for :lines, allow_destroy: true, reject_if: :all_blank

  validates :number, presence: true, uniqueness: true
  validates :state, inclusion: { in: STATES }

  before_validation :assign_number, on: :create
  before_save :recalculate_total

  scope :open, -> { where(state: "open") }
  scope :shipped, -> { where(state: "shipped") }
  scope :cancelled, -> { where(state: "cancelled") }
  scope :recent, ->(days = 30) { where(created_at: days.days.ago..) }

  STATES.each do |state|
    define_method(:"#{state}?") { self.state == state }
  end

  # A state transition by name: the name comes from the STATES list above,
  # never from a request, so the dynamic call is bounded.
  def transition_to(state)
    raise ArgumentError, "unknown state #{state}" unless STATES.include?(state)

    public_send(:"mark_#{state}!")
  end

  def mark_paid!
    update!(state: "paid", paid_at: Time.current)
  end

  def mark_shipped!
    update!(state: "shipped", shipped_at: Time.current)
  end

  def cancel!
    raise AlreadyShipped, "Order #{number} has already shipped" if shipped?

    transaction do
      lines.each(&:release_stock!)
      update!(state: "cancelled", cancelled_at: Time.current)
    end
  end

  def open?
    state == "open"
  end

  def total
    Money.new(total_cents, currency)
  end

  def to_param
    number
  end

  def summary
    <<~TEXT
      Order #{number} (#{state})
      #{lines.size} lines, total #{total.format}
      Placed #{created_at.to_date}
    TEXT
  end

  private

  def assign_number
    self.number ||= loop do
      candidate = "O-#{SecureRandom.alphanumeric(8).upcase}"
      break candidate unless self.class.exists?(number: candidate)
    end
  end

  def recalculate_total
    self.total_cents = lines.reject(&:marked_for_destruction?).sum do |line|
      line.unit_price_cents * line.quantity
    end
  end
end
