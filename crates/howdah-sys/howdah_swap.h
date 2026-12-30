/* Which functions a hook may take over. Include after the PHP headers. */
#ifndef HOWDAH_SWAP_H
#define HOWDAH_SWAP_H

/* 1 iff `f`, a function-table entry or NULL, is an internal function that is in
 * use. Before PHP 8, disable_functions leaves the entry in the table and gives it
 * a handler that only warns, and function_exists() tells a disabled function by
 * that handler. Replacing it would make the function look enabled. PHP 8 removes
 * the entry. PHP applies disable_functions after MINIT, so a swap made there
 * needs no check (sink_hook.c), and a class in disable_classes has no methods
 * left to look up. */
static inline int howdah_can_swap(const zend_function *f) {
    if (!f || f->type != ZEND_INTERNAL_FUNCTION) {
        return 0;
    }
#if PHP_VERSION_ID < 80000
    if (f->internal_function.handler == ZEND_FN(display_disabled_function)) {
        return 0;
    }
#endif
    return 1;
}

#endif /* HOWDAH_SWAP_H */
