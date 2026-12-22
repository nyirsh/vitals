/* libhttp's start, and a stand-in for every function Sony's exports, which the written ones (the other
 * files) take the place of (common/vitals_module.h) */

#define VITALS_LOG_PRINTF vh_log
#include "vitals_module.h"

#define CELLHTTP_EXPORT(nid, name) VITALS_STAND_IN(name)
#define CELLHTTPUTIL_EXPORT(nid, name) VITALS_STAND_IN(name)
#include "cellhttp_exports.h"

VITALS_MODULE_START("libhttp")
