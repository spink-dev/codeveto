# frozen_string_literal: true

namespace :inventory do
  desc "Import a supplier stock file: rake inventory:import[path/to/file.csv]"
  task :import, [:path] => :environment do |_task, args|
    path = args.fetch(:path) { abort "usage: rake inventory:import[path]" }
    result = Inventory::Importer.new(path).call

    Inventory::Report.new(result, directory: File.dirname(path)).write
    abort "import finished with #{result.errors.size} errors" unless result.ok?
  end

  desc "Print the git revision the stock data was built from"
  task :revision do
    require "open3"

    out, status = Open3.capture2("git", "rev-parse", "--short", "HEAD")
    puts status.success? ? out : "unknown"
  end

  desc "Reindex every product, stopping cleanly on Ctrl-C"
  task reindex: :environment do
    Product.find_each do |product|
      product.reindex!
    rescue StandardError => e
      warn "skipping #{product.sku}: #{e.message}"
    end
  rescue Interrupt
    warn "interrupted"
    exit 130
  end
end
