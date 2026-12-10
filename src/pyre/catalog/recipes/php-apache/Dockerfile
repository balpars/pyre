# Recipe "php-apache": PHP inside Apache (mod_php, prefork), the official docker-library build.
# PYRE_VERSION is the PHP version, chosen from the CVE's affected ranges and the image's tags
# (target_select), never by hand. The configuration is PHP's own php.ini-production, as most
# deployments start from it; the app is one PHP page: by default one that accepts a form post
# (pages/form.php), or another from pages/ chosen by the catalog (PYRE_PAGE). PYRE_VARIANT
# "mitigated" adds the CVE's configuration mitigation (mitigation.conf), set by Apache with
# php_admin_* so that the application cannot override it.
ARG PYRE_VERSION
FROM php:${PYRE_VERSION}-apache
ARG PYRE_VARIANT
ARG PYRE_PAGE=form
RUN cp "$PHP_INI_DIR/php.ini-production" "$PHP_INI_DIR/php.ini"
COPY pages/${PYRE_PAGE}.php /var/www/html/index.php
COPY mitigation.conf /opt/pyre/mitigation.conf
RUN if [ "$PYRE_VARIANT" = "mitigated" ]; then \
      cp /opt/pyre/mitigation.conf /etc/apache2/conf-enabled/zz-pyre-mitigation.conf; \
    fi \
 && rm -rf /opt/pyre
