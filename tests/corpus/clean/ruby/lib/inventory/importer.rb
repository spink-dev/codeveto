# frozen_string_literal: true

require "csv"
require "json"
require "logger"

module Inventory
  # Imports a supplier's stock file.
  #
  # Files are read with File.open / File.foreach, never with Kernel#open:
  # a path such as "|cmd" would run a command.
  class Importer
    Result = Struct.new(:created, :updated, :skipped, :errors, keyword_init: true) do
      def ok?
        errors.empty?
      end
    end

    PARSERS = {
      ".csv" => :parse_csv,
      ".json" => :parse_json
    }.freeze

    DEFAULTS_PATH = File.expand_path("defaults.json", __dir__)

    attr_reader :path, :logger

    def initialize(path, logger: Logger.new($stdout))
      @path = path
      @logger = logger
    end

    def call
      result = Result.new(created: 0, updated: 0, skipped: 0, errors: [])
      parser = PARSERS.fetch(File.extname(path).downcase) do
        raise ArgumentError, "unsupported file type: #{path}"
      end

      send(parser) do |row|
        import_row(row, result)
      end

      logger.info("imported #{path}: #{result.created} created, #{result.updated} updated")
      result
    end

    def defaults
      @defaults ||= JSON.parse(File.read(DEFAULTS_PATH))
    end

    private

    def parse_csv
      CSV.foreach(path, headers: true, header_converters: :symbol) do |row|
        yield row.to_h
      end
    end

    def parse_json
      File.open(path, "r:bom|utf-8") do |file|
        JSON.parse(file.read, symbolize_names: true).each { |row| yield row }
      end
    end

    def import_row(row, result)
      sku = row[:sku].to_s.strip
      if sku.empty?
        result.skipped += 1
        return
      end

      product = Product.find_or_initialize_by(sku: sku)
      product.assign_attributes(defaults.merge(attributes_from(row)))
      created = product.new_record?
      product.save!
      created ? result.created += 1 : result.updated += 1
    rescue ActiveRecord::RecordInvalid, ArgumentError => e
      result.errors << "#{sku}: #{e.message}"
    end

    def attributes_from(row)
      {
        "name" => row[:name],
        "quantity" => Integer(row[:quantity] || 0),
        "unit_price_cents" => (BigDecimal(row[:price].to_s) * 100).to_i
      }.compact
    end
  end

  # Writes a stock report next to the import.
  class Report
    def initialize(result, directory:)
      @result = result
      @directory = directory
    end

    def write
      File.open(File.join(@directory, "report.txt"), "w") do |io|
        io.puts("created: #{@result.created}")
        io.puts("updated: #{@result.updated}")
        io.puts("skipped: #{@result.skipped}")
        @result.errors.each { |line| io.puts("error: #{line}") }
      end
    end
  end

  # A cache keyed by supplier; `open` here is this class's own method.
  class SupplierCache
    def initialize
      @entries = {}
    end

    def open(supplier)
      @entries[supplier] ||= Importer.new(supplier.feed_path)
    end

    def warm(suppliers)
      suppliers.each { |supplier| open(supplier) }
    end
  end
end
