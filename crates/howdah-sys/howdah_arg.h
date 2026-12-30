/* Coerce-once access to a guarded call's string argument.
 *
 * A sink trampoline runs BEFORE the PHP function parses its parameters, so an
 * argument PHP is about to turn into a string (an int, a float, a bool, an
 * object with __toString) is not a string yet when the guard looks. Reading
 * only IS_STRING arguments made every such call fail open.
 *
 * howdah_arg_coerce() closes that without running user code twice: it performs
 * PHP's OWN weak string conversion on the argument slot of the call frame, the
 * same routine and the same in-place write the function's parameter parsing
 * would do a moment later (zend_parse_arg_str_weak on 7.0+, the "s" specifier
 * of zend_parse_parameters on 5.x). The guard then reads the resulting string,
 * and so does PHP: its parser finds a string in the slot and converts nothing.
 * __toString therefore runs exactly once, and the guard and PHP use the very
 * same bytes. Only the callee's frame is written; the caller's variable is not
 * touched (as with PHP's own parsing).
 *
 * What is deliberately left alone (HOWDAH_COERCE_NONE: the caller chains to the
 * original, which treats the value exactly as before):
 *   - an absent argument and NULL (PHP reads NULL as "" or as "not given");
 *   - arrays and resources (PHP rejects them for a string parameter);
 *   - any non-string when the calling file uses strict_types (PHP throws a
 *     TypeError instead of converting, so there is nothing to run);
 *   - an object PHP cannot convert (no __toString): PHP reports it.
 *
 * HOWDAH_COERCE_ABORT: the conversion ran user code and failed (a __toString
 * that threw, or returned a non-string). PHP would not run the function either;
 * the trampoline must return WITHOUT calling the original, or __toString would
 * run a second time and could answer differently.
 *
 * Include after the PHP headers. NTS only, like the rest of Howdah. */
#ifndef HOWDAH_ARG_H
#define HOWDAH_ARG_H

#define HOWDAH_COERCE_NONE  0
#define HOWDAH_COERCE_STR   1
#define HOWDAH_COERCE_ABORT (-1)

#if defined(__GNUC__)
# define HOWDAH_ARG_UNUSED __attribute__((unused))
#else
# define HOWDAH_ARG_UNUSED
#endif

#if PHP_VERSION_ID >= 70000

/* A float argument as the integer PHP will read for an int parameter. PHP 7+
 * refuses a value that does not fit, so there is no such integer: 0. That case
 * must not reach zend_dval_to_lval(), which warns about it on PHP 8.5+. */
HOWDAH_ARG_UNUSED static zend_long howdah_dval_to_lval(double d) {
    return zend_finite(d) && ZEND_DOUBLE_FITS_LONG(d) ? zend_dval_to_lval(d) : 0;
}

/* n is 1-based. Must be called from the internal function's own frame (the
 * trampoline), so strict_types is read from the right caller. */
HOWDAH_ARG_UNUSED static int howdah_arg_coerce(zend_execute_data *execute_data, uint32_t n) {
    zval *a;
    zend_string *s = NULL;
    int user_code = 0;
    if (n < 1 || ZEND_NUM_ARGS() < n) {
        return HOWDAH_COERCE_NONE;
    }
    a = ZEND_CALL_ARG(execute_data, n);
    switch (Z_TYPE_P(a)) {
        case IS_STRING:
            return HOWDAH_COERCE_STR;
        case IS_FALSE:
        case IS_TRUE:
        case IS_LONG:
        case IS_DOUBLE:
            break;
        case IS_OBJECT:
            user_code = Z_OBJCE_P(a)->__tostring != NULL;
            break;
        default: /* undef, null, array, resource, reference */
            return HOWDAH_COERCE_NONE;
    }
    if (ZEND_ARG_USES_STRICT_TYPES()) {
        return HOWDAH_COERCE_NONE;
    }
#if PHP_VERSION_ID >= 80600
    /* 8.6 returns the string (NULL on failure) instead of filling *dest. */
    s = zend_parse_arg_str_weak(a, n);
    if (s) {
#elif PHP_VERSION_ID >= 80100
    if (zend_parse_arg_str_weak(a, &s, n)) {
#else
    if (zend_parse_arg_str_weak(a, &s)) {
#endif
        return Z_TYPE_P(a) == IS_STRING ? HOWDAH_COERCE_STR : HOWDAH_COERCE_NONE;
    }
    return (EG(exception) || user_code) ? HOWDAH_COERCE_ABORT : HOWDAH_COERCE_NONE;
}
# define HOWDAH_COERCE(n) howdah_arg_coerce(execute_data, (uint32_t)(n))

#else /* PHP 5.x */

HOWDAH_ARG_UNUSED static long howdah_dval_to_lval(double d) {
    return zend_dval_to_lval(d);
}

/* n is 1-based, at most 5 (the deepest string argument any guard reads). */
HOWDAH_ARG_UNUSED static int howdah_arg_coerce(INTERNAL_FUNCTION_PARAMETERS, int n) {
    zval **all[8];
    zval *d1 = NULL, *d2 = NULL, *d3 = NULL, *d4 = NULL;
    char *s = NULL;
    int l = 0, r = FAILURE, user_code = 0;
    int argc = ZEND_NUM_ARGS();
    if (n < 1 || n > 5 || argc < n || argc > 8
        || zend_get_parameters_array_ex(argc, all) != SUCCESS) {
        return HOWDAH_COERCE_NONE;
    }
    switch (Z_TYPE_PP(all[n - 1])) {
        case IS_STRING:
            return HOWDAH_COERCE_STR;
        case IS_BOOL:
        case IS_LONG:
        case IS_DOUBLE:
            break;
        case IS_OBJECT:
            user_code = Z_OBJ_HT_PP(all[n - 1])->get_class_entry != NULL
                        && Z_OBJCE_PP(all[n - 1])->__tostring != NULL;
            break;
        default: /* null, array, resource */
            return HOWDAH_COERCE_NONE;
    }
    /* Parse the first n arguments: n-1 untouched zvals, then PHP's own "s". */
    switch (n) {
        case 1: r = zend_parse_parameters_ex(ZEND_PARSE_PARAMS_QUIET, 1 TSRMLS_CC, "s", &s, &l); break;
        case 2: r = zend_parse_parameters_ex(ZEND_PARSE_PARAMS_QUIET, 2 TSRMLS_CC, "zs", &d1, &s, &l); break;
        case 3: r = zend_parse_parameters_ex(ZEND_PARSE_PARAMS_QUIET, 3 TSRMLS_CC, "zzs", &d1, &d2, &s, &l); break;
        case 4: r = zend_parse_parameters_ex(ZEND_PARSE_PARAMS_QUIET, 4 TSRMLS_CC, "zzzs", &d1, &d2, &d3, &s, &l); break;
        case 5: r = zend_parse_parameters_ex(ZEND_PARSE_PARAMS_QUIET, 5 TSRMLS_CC, "zzzzs", &d1, &d2, &d3, &d4, &s, &l); break;
        default: break;
    }
    if (r == SUCCESS) {
        return HOWDAH_COERCE_STR;
    }
    return (EG(exception) || user_code) ? HOWDAH_COERCE_ABORT : HOWDAH_COERCE_NONE;
}
# define HOWDAH_COERCE(n) howdah_arg_coerce(INTERNAL_FUNCTION_PARAM_PASSTHRU, (int)(n))

#endif

#endif /* HOWDAH_ARG_H */
