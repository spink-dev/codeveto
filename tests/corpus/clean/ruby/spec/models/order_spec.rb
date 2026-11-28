# frozen_string_literal: true

require "rails_helper"

RSpec.describe Order do
  let(:user) { create(:user) }
  let(:order) { create(:order, user: user) }

  describe "#total" do
    it "sums the lines" do
      create(:order_line, order: order, unit_price_cents: 1_000, quantity: 2)
      create(:order_line, order: order, unit_price_cents: 500, quantity: 1)

      expect(order.reload.total.cents).to eq(2_500)
    end
  end

  describe "#transition_to" do
    it "moves through the known states" do
      order.transition_to("paid")
      expect(order).to be_paid
    end

    it "rejects unknown states" do
      expect { order.transition_to("debugger") }.to raise_error(ArgumentError)
    end

    it "calls private helpers through send in tests only" do
      expect(order.send(:assign_number)).to start_with("O-")
    end
  end

  describe "#cancel!" do
    it "refuses a shipped order" do
      order.mark_shipped!

      expect { order.cancel! }.to raise_error(Order::AlreadyShipped)
    end

    it "releases stock" do
      line = create(:order_line, order: order, quantity: 3)

      expect { order.cancel! }.to change { line.product.reload.stock }.by(3)
    end
  end

  describe "#summary" do
    it "mentions the number and state" do
      expect(order.summary).to include(order.number, "open")
    end
  end
end
