rockspec_format = "3.0"
package = "shop"
version = "1.2.0-1"
source = {
   url = "git+https://github.com/example/lua-shop.git",
   tag = "v1.2.0",
}
description = {
   summary = "Shop helpers for OpenResty",
   detailed = [[
      Request helpers { and a tiny router } for the shop's edge workers.
   ]],
   homepage = "https://github.com/example/lua-shop",
   license = "MIT",
}
dependencies = {
   "lua >= 5.1",
   "lua-resty-http ~> 0.17",
   "penlight == 1.14.0", -- pinned by the platform team
}
test_dependencies = {
   "busted >= 2.2",
}
build = {
   type = "builtin",
   modules = {
      ["shop"] = "src/shop/init.lua",
      ["shop.router"] = "src/shop/router.lua",
   },
}
