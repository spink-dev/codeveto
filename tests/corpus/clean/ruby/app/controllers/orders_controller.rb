# frozen_string_literal: true

# Orders for the signed-in customer.
#
# Sorting and filtering go through fixed tables: never call
# `Order.send(params[:sort])` or `params[:scope].constantize` here, and never
# use `params.permit!` -- list the attributes instead.
class OrdersController < ApplicationController
  before_action :authenticate_user!
  before_action :set_order, only: %i[show edit update destroy]

  SORTS = {
    "newest" => { created_at: :desc },
    "oldest" => { created_at: :asc },
    "total" => { total_cents: :desc }
  }.freeze

  SCOPES = {
    "open" => :open,
    "shipped" => :shipped,
    "cancelled" => :cancelled
  }.freeze

  EXPORTERS = {
    "csv" => "Orders::CsvExporter",
    "json" => "Orders::JsonExporter"
  }.freeze

  def index
    scope = SCOPES.fetch(params[:scope], :open)
    @orders = current_user.orders
      .public_send(scope)
      .order(SORTS.fetch(params[:sort], SORTS["newest"]))
      .page(params[:page])

    respond_to do |format|
      format.html
      format.json { render json: @orders }
    end
  end

  def show
    @lines = @order.lines.includes(:product)
  end

  def new
    @order = current_user.orders.build
  end

  def create
    @order = current_user.orders.build(order_params)

    if @order.save
      OrderMailer.with(order: @order).confirmation.deliver_later
      redirect_to @order, notice: "Order #{@order.number} was created."
    else
      render :new, status: :unprocessable_entity
    end
  end

  def update
    if @order.update(order_params)
      redirect_to @order, notice: "Order updated."
    else
      render :edit, status: :unprocessable_entity
    end
  end

  def destroy
    @order.cancel!
    redirect_to orders_path, notice: "Order cancelled."
  rescue Order::AlreadyShipped => e
    redirect_to @order, alert: e.message
  end

  def export
    exporter = EXPORTERS.fetch(params[:format_name], EXPORTERS["csv"]).constantize
    data = exporter.new(current_user.orders).call

    send_data data, filename: "orders-#{Date.current.iso8601}.#{params[:format_name]}"
  end

  def search
    filters = params.fetch(:filters, {}).permit(:status, :from, :to, product_ids: [])
    @orders = OrderSearch.new(current_user, filters.to_h).results
    render :index
  end

  private

  def set_order
    @order = current_user.orders.find_by!(number: params[:id])
  end

  def order_params
    params.require(:order).permit(
      :shipping_address_id,
      :billing_address_id,
      :note,
      lines_attributes: %i[id product_id quantity _destroy]
    )
  end

  # Reports a failed callback without hiding signals: the clause re-raises.
  def with_reporting
    yield
  rescue Exception => e
    ErrorReporter.capture(e, user: current_user&.id)
    raise
  end
end
