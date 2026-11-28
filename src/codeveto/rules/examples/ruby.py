"""Examples for the ruby pack."""

from codeveto.rules.base import bad, good

EXAMPLES = {
    "ruby/debugger": [
        bad(
            "app/controllers/orders_controller.rb",
            "class OrdersController < ApplicationController\n"
            "  def create\n"
            "    @order = Order.new(order_params)\n"
            "    binding.pry  # expect\n"
            "    @order.save!\n"
            "  end\n"
            "end\n",
            note="The first request that reaches it hangs the worker.",
        ),
        bad(
            "lib/importer.rb",
            "def import(rows)\n"
            "  rows.each do |row|\n"
            "    byebug if row[:sku].nil?  # expect\n"
            "    Product.upsert(row)\n"
            "  end\n"
            "  debugger  # expect\n"
            "end\n",
            note="Conditional breakpoints and the debug gem's debugger count too.",
        ),
        bad(
            "spec/models/order_spec.rb",
            "RSpec.describe Order do\n"
            "  it 'totals the lines' do\n"
            "    binding.irb  # expect\n"
            "    expect(order.total).to eq(30)\n"
            "  end\n"
            "end\n",
            note="In a spec it hangs the CI run.",
        ),
        good(
            "lib/importer.rb",
            "# Drop into binding.pry here when a row fails to parse.\n"
            "def import(rows)\n"
            "  logger.debug(\"skipping byebug and debugger rows\")\n"
            "  rows.each { |row| Product.upsert(row) }\n"
            "end\n",
            note="Mentions in comments and strings.",
        ),
        good(
            "lib/tools/session.rb",
            "class Session\n"
            "  attr_reader :debugger\n"
            "\n"
            "  def debugger\n"
            "    @debugger ||= Debugger.new(self)\n"
            "  end\n"
            "\n"
            "  def attach\n"
            "    debugger.attach(pid, debugger: true)\n"
            "  end\n"
            "end\n",
            note="A method of your own named debugger, its receiver use and a keyword label.",
        ),
    ],
    "ruby/dynamic-send": [
        bad(
            "app/controllers/reports_controller.rb",
            "class ReportsController < ApplicationController\n"
            "  def show\n"
            "    @rows = Report.send(params[:kind], current_user)  # expect\n"
            "  end\n"
            "end\n",
            note="?kind=destroy_all calls Report.destroy_all.",
        ),
        bad(
            "app/controllers/exports_controller.rb",
            "class ExportsController < ApplicationController\n"
            "  def create\n"
            "    exporter = \"#{params[:format].camelize}Exporter\".constantize  # expect\n"
            "    klass = Object.const_get(params[:model])  # expect\n"
            "    render json: exporter.new(klass.all).call\n"
            "  end\n"
            "end\n",
            note="Interpolated into a class name, or passed to const_get.",
        ),
        bad(
            "app/controllers/items_controller.rb",
            "class ItemsController < ApplicationController\n"
            "  def index\n"
            "    @items = Item.order(:id).public_send params[:scope]  # expect\n"
            "    @kind = params.fetch(:type)  # a plain read\n"
            "      .classify\n"
            "      .safe_constantize  # expect\n"
            "  end\n"
            "end\n",
            note="Without parentheses, and a chain broken over lines.",
        ),
        good(
            "app/controllers/items_controller.rb",
            "class ItemsController < ApplicationController\n"
            "  SCOPES = { 'active' => :active, 'archived' => :archived }.freeze\n"
            "\n"
            "  def index\n"
            "    scope = SCOPES.fetch(params[:scope], :active)\n"
            "    @items = Item.public_send(scope)\n"
            "    @items = @items.send(:with_owner, params[:owner_id])\n"
            "  end\n"
            "end\n",
            note="The method comes from an allow-list; params only as a later argument.",
        ),
        good(
            "app/controllers/sorts_controller.rb",
            "class SortsController < ApplicationController\n"
            "  ALLOWED = %w[name created_at].freeze\n"
            "\n"
            "  def index\n"
            "    # Never write Item.send(params[:sort]) here.\n"
            "    @items = Item.public_send(params[:sort]) if ALLOWED.include?(params[:sort])\n"
            "    @type = 'Item'.constantize\n"
            "  end\n"
            "end\n",
            note="A same-line allow-list guard, a comment and a literal class name.",
        ),
    ],
    "ruby/kernel-open": [
        bad(
            "app/controllers/imports_controller.rb",
            "class ImportsController < ApplicationController\n"
            "  def create\n"
            "    data = open(params[:url]).read  # expect\n"
            "    Import.create!(data: data)\n"
            "  end\n"
            "end\n",
            note="?url=|rm -rf ~ runs a command.",
        ),
        bad(
            "lib/tasks/report.rake",
            "task :report do\n"
            "  Kernel.open(\"| git log --oneline\") { |io| puts io.read }  # expect\n"
            "  open(report_path, 'w') { |f| f.write(summary) }  # expect\n"
            "end\n",
            note="A literal starting with | is a command (error); a variable path is a warning.",
        ),
        bad(
            "app/controllers/feeds_controller.rb",
            "require 'open-uri'\n"
            "\n"
            "class FeedsController < ApplicationController\n"
            "  def preview\n"
            "    @xml = URI.open(params[:url]).read  # expect\n"
            "  end\n"
            "end\n",
            note="URI.open passes a string that is not an absolute URL (|cmd) to Kernel#open.",
        ),
        good(
            "app/jobs/feed_refresh_job.rb",
            "require 'open-uri'\n"
            "\n"
            "class FeedRefreshJob < ApplicationJob\n"
            "  def perform(feed_url)\n"
            "    xml = URI.open(feed_url).read\n"
            "    Feed.find_by!(url: feed_url).update!(xml: xml)\n"
            "  end\n"
            "end\n",
            note="URI.open of a stored URL is an ordinary download.",
        ),
        good(
            "lib/tasks/report.rake",
            "task :report do\n"
            "  File.open(report_path, 'w') { |f| f.write(summary) }\n"
            "  body = URI.open(feed_url).read\n"
            "  template = open(File.join(__dir__, 'report.erb')).read\n"
            "  defaults = open(DEFAULTS_PATH).read\n"
            "end\n",
            note="File.open, URI.open and fixed paths.",
        ),
        good(
            "lib/cache/store.rb",
            "class Store\n"
            "  def open(key)\n"
            "    @entries.fetch(key)\n"
            "  end\n"
            "\n"
            "  def read(key)\n"
            "    open(key)\n"
            "  end\n"
            "end\n",
            note="The file defines its own open.",
        ),
    ],
    "ruby/permit-all": [
        bad(
            "app/controllers/users_controller.rb",
            "class UsersController < ApplicationController\n"
            "  def update\n"
            "    @user.update!(params.require(:user).permit!)  # expect\n"
            "  end\n"
            "end\n",
            note="user[admin]=true now reaches the model.",
        ),
        bad(
            "app/controllers/settings_controller.rb",
            "class SettingsController < ApplicationController\n"
            "  def update\n"
            "    attrs = params[:settings]\n"
            "      .permit!  # expect\n"
            "    current_account.update(attrs)\n"
            "  end\n"
            "end\n",
        ),
        good(
            "app/controllers/users_controller.rb",
            "class UsersController < ApplicationController\n"
            "  def update\n"
            "    @user.update!(user_params)\n"
            "  end\n"
            "\n"
            "  private\n"
            "\n"
            "  def user_params\n"
            "    params.require(:user).permit(:name, :email)\n"
            "  end\n"
            "end\n",
            note="The fix: list the attributes.",
        ),
        good(
            "lib/strong_hash.rb",
            "class StrongHash\n"
            "  # params.permit! is what we avoid here.\n"
            "  def permit!\n"
            "    @values.each_value { |v| v.permit! if v.respond_to?(:permit!) }\n"
            "  end\n"
            "end\n",
            note="Defining permit!, and calling it on something that is not params.",
        ),
    ],
    "ruby/rescue-exception": [
        bad(
            "app/jobs/sync_job.rb",
            "class SyncJob < ApplicationJob\n"
            "  def perform(account)\n"
            "    account.sync!\n"
            "  rescue Exception => e  # expect\n"
            "    Rails.logger.error(e.message)\n"
            "  end\n"
            "end\n",
            note="A SIGTERM during a deploy is logged and ignored.",
        ),
        bad(
            "lib/poller.rb",
            "loop do\n"
            "  begin\n"
            "    poll_once\n"
            "  rescue Timeout::Error, ::Exception  # expect\n"
            "    sleep 5\n"
            "  end\n"
            "end\n",
            note="Ctrl-C can no longer stop the loop.",
        ),
        good(
            "app/jobs/sync_job.rb",
            "class SyncJob < ApplicationJob\n"
            "  def perform(account)\n"
            "    account.sync!\n"
            "  rescue StandardError => e\n"
            "    Rails.logger.error(e.message)\n"
            "  rescue Exception => e\n"
            "    Sentry.capture_exception(e)\n"
            "    raise\n"
            "  end\n"
            "end\n",
            note="StandardError, and Exception re-raised after reporting.",
        ),
        good(
            "lib/client.rb",
            "def fetch\n"
            "  http.get(path)\n"
            "rescue Net::HTTP::Exception, MyApp::Exception => e\n"
            "  # rescue Exception would also catch Interrupt\n"
            "  handle(e)\n"
            "end\n",
            note="Namespaced classes named Exception, and a comment.",
        ),
    ],
}
