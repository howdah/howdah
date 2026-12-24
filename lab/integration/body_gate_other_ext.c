/* Lab only (see body_gate.sh): an extension that installs its own request-start
 * hook, on PHP 8. By default it uses PHP's
 * sapi_register_input_filter(), which drops whatever was installed before it.
 * With -DCHAIN it keeps the previous hook and input filter and calls them, as
 * Howdah does. With -DINIT_ONLY it drops the hook but leaves the input filter
 * alone; with -DFILTER_ONLY it is the other way round. */
#include "main/php.h"
#include "SAPI.h"

#ifdef CHAIN
static unsigned int (*prev_init)(void);
static unsigned int other_init(void) { return prev_init ? prev_init() : 0; }
#elif !defined(FILTER_ONLY)
static unsigned int other_init(void) { return 0; }
#endif
#ifdef CHAIN
static unsigned int (*prev_filter)(int, const char *, char **, size_t, size_t *);
static unsigned int other_filter(int arg, const char *var, char **val, size_t len, size_t *new_len) {
    return prev_filter(arg, var, val, len, new_len);
}
#elif !defined(INIT_ONLY)
static unsigned int other_filter(int arg, const char *var, char **val, size_t len, size_t *new_len) {
    (void)arg; (void)var; (void)val;
    if (new_len) { *new_len = len; }
    return 1;
}
#endif

static PHP_MINIT_FUNCTION(other) {
    (void)type; (void)module_number;
#ifdef CHAIN
    prev_init = sapi_module.input_filter_init;
    sapi_module.input_filter_init = other_init;
    prev_filter = sapi_module.input_filter;
    sapi_module.input_filter = other_filter;
#elif defined(FILTER_ONLY)
    sapi_module.input_filter = other_filter;
#elif defined(INIT_ONLY)
    sapi_module.input_filter_init = other_init;
#else
    sapi_register_input_filter(other_filter, other_init);
#endif
    return SUCCESS;
}

zend_module_entry other_module_entry = {
    STANDARD_MODULE_HEADER, "lab_other", NULL, PHP_MINIT(other), NULL, NULL, NULL, NULL, "0",
    STANDARD_MODULE_PROPERTIES
};
ZEND_GET_MODULE(other)
