@LUA_TUNE@    # Loads the hpm_fp and hpm_challenge functions used in the frontends.
    lua-load @LUA@
    # The panel adds and removes rules through this socket without a reload; it needs admin level.
    stats socket @STATS_SOCKET@ mode 600 level admin
