/* Lab only (recycle_container.sh, recycle_apache_container.sh): the
 * CVE-2026-129182 shape. The ini entry lab.fatal raises E_ERROR when PHP
 * restores it at the end of a request.
 *
 * It logs a line of its own first. Howdah can end the worker before PHP logs the
 * fatal, and that line is then the proof that the restore was reached. */
#include "php.h"
#include "php_ini.h"

/* Gone in PHP 8, where php_log_err() takes the message alone. */
#ifndef TSRMLS_CC
#define TSRMLS_CC
#endif

static PHP_INI_MH(on_fatal)
{
	if (stage == ZEND_INI_STAGE_DEACTIVATE) {
		php_log_err("lab: ini restore reached" TSRMLS_CC);
		zend_error(E_ERROR, "lab: fatal during ini restore");
	}
	return SUCCESS;
}

PHP_INI_BEGIN()
	PHP_INI_ENTRY("lab.fatal", "0", PHP_INI_ALL, on_fatal)
PHP_INI_END()

static PHP_MINIT_FUNCTION(labfatal)
{
	REGISTER_INI_ENTRIES();
	return SUCCESS;
}

zend_module_entry labfatal_module_entry = {
	STANDARD_MODULE_HEADER, "labfatal", NULL, PHP_MINIT(labfatal), NULL, NULL, NULL, NULL, "0",
	STANDARD_MODULE_PROPERTIES
};
ZEND_GET_MODULE(labfatal)
