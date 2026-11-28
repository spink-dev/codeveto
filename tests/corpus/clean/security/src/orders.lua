-- Orders over lua-resty with escaped values.
-- Never: db:exec("DELETE FROM orders WHERE name = '" .. name .. "'")
local http = require("resty.http")

local _M = {}

local TABLE = "orders"

function _M.purge(db, name)
  return db:exec("DELETE FROM orders WHERE name = " .. ngx.quote_sql_str(name))
end

function _M.count(db)
  return db:query("SELECT COUNT(*) FROM orders")
end

function _M.fetch(url)
  local httpc = http.new()
  return httpc:request_uri(url, { ssl_verify = true })
end

function _M.compile(source)
  local env = { math = math, string = string }
  return load(source, "=order-rule", "t", env)
end

function _M.jitter()
  return math.random(100)
end

return _M
