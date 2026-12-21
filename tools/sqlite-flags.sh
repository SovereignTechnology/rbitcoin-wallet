#!/usr/bin/env bash
# Source this before any cargo command that builds `rbw-walletdb` (spec/05 WF-028).
#
# The bundled SQLite is built with these flags: the options Bitcoin Core's own build of it has
# (core:depends/packages/sqlite.mk) as far as rusqlite can be linked with them, and without what rusqlite's build script
# adds for other programs. `sqlite3_load_extension`, full-text search, R-trees and the like are not in it. A build
# without the flags compiles and opens no wallet: `rbw_walletdb::sqlite::check_build` reads `PRAGMA compile_options`.
#
# The build script of libsqlite3-sys appends LIBSQLITE3_FLAGS after its own flags, and the last one wins. It builds
# SQLite again when the variable changes. Not here: OMIT_AUTOINIT, because rusqlite never calls sqlite3_initialize.
export LIBSQLITE3_FLAGS="\
 -DSQLITE_DQS=0\
 -DSQLITE_DEFAULT_MEMSTATUS=0\
 -DSQLITE_LIKE_DOESNT_MATCH_BLOBS\
 -DSQLITE_OMIT_DECLTYPE\
 -DSQLITE_OMIT_DEPRECATED\
 -DSQLITE_OMIT_JSON\
 -DSQLITE_OMIT_LOAD_EXTENSION\
 -DSQLITE_OMIT_PROGRESS_CALLBACK\
 -DSQLITE_OMIT_SHARED_CACHE\
 -USQLITE_ENABLE_LOAD_EXTENSION\
 -USQLITE_ENABLE_COLUMN_METADATA\
 -USQLITE_ENABLE_DBSTAT_VTAB\
 -USQLITE_ENABLE_FTS3\
 -USQLITE_ENABLE_FTS3_PARENTHESIS\
 -USQLITE_ENABLE_FTS5\
 -USQLITE_ENABLE_JSON1\
 -USQLITE_ENABLE_RTREE\
 -USQLITE_ENABLE_STAT4\
 -USQLITE_SOUNDEX\
 -USQLITE_USE_URI\
 -USQLITE_DEFAULT_FOREIGN_KEYS"
# With this set the build script would look for a SQLite of the system's.
unset LIBSQLITE3_SYS_USE_PKG_CONFIG
