/*
 * Minimal libltdl preloaded-symbol table for the standalone
 * cache-poisoning acceptance harness. The real Squid executable gets an
 * equivalent table from libtool; the harness loads no modules, so an empty
 * table is sufficient.
 */

#include <ltdl.h>

const lt_dlsymlist lt__PROGRAM__LTX_preloaded_symbols[] = {
    { (const char *)0, (lt_ptr)0 }
};
