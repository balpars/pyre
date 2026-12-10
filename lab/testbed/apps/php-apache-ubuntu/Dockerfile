# PYRE testbed app: PHP under Apache (mod_php) on Ubuntu 24.04. Lab-only.
# Apache starts as root and serves from www-data children, like a classic LAMP host.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends apache2 libapache2-mod-php \
    && rm -rf /var/lib/apt/lists/* /var/www/html/index.html \
    && echo "ServerName testbed" > /etc/apache2/conf-enabled/servername.conf \
    # The mock vulnerability API URLs have no .php suffix, like in the other apps.
    && printf '%s\n' '<Directory /var/www/html/vuln>' '  Options +MultiViews' \
         '  MultiviewsMatch Any' '</Directory>' \
         > /etc/apache2/conf-enabled/pyre-vuln.conf

COPY index.php health.php /var/www/html/
COPY vuln/ /var/www/html/vuln/

# Declared after the dependencies so both variants share the cached layers above.
ARG PYRE_VARIANT=vulnerable
RUN printf '%s' "$PYRE_VARIANT" > /etc/pyre-variant

CMD ["apache2ctl", "-D", "FOREGROUND"]
