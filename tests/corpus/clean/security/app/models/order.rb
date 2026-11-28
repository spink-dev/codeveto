# frozen_string_literal: true

require "open3"
require "shellwords"

# Orders: placeholders for SQL, argument vectors for commands.
#
#   Order.where("name = '#{name}'")   # never like this
class Order < ApplicationRecord
  STATUS_COLUMN = "status"

  scope :named, ->(name) { where("name = ?", name) }
  scope :open_ones, -> { where("#{STATUS_COLUMN} = ?", "open") }

  class_eval <<~RUBY, __FILE__, __LINE__ + 1
    def self.recent(limit = 10) = order(created_at: :desc).limit(limit)
  RUBY

  def self.purge(id)
    connection.execute("DELETE FROM orders WHERE id = #{connection.quote(id)}")
  end

  def self.total_for(customer_id)
    where("customer_id = ? AND total > ?", customer_id, 0).sum(:total)
  end

  def archive(dir)
    system("tar", "czf", File.join(dir, "orders.tgz"), "data/orders")
    out, _status = Open3.capture2("du", "-sh", dir)
    `ls #{Shellwords.escape(dir)}`
    out
  end

  def snapshot
    Marshal.load(Marshal.dump(attributes))
  end

  def settings(yaml)
    YAML.safe_load(yaml, permitted_classes: [Symbol])
  end

  def http(uri)
    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = true
    http.verify_mode = OpenSSL::SSL::VERIFY_PEER
    http
  end

  def reset_token
    SecureRandom.urlsafe_base64(32)
  end

  def cache_key_digest
    Digest::MD5.hexdigest(cache_key)
  end
end
