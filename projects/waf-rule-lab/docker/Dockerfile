FROM php:8.2-apache
# Debian's libapache2-mod-security2 provides ModSecurity v2 for Apache.
RUN apt-get update && apt-get install -y --no-install-recommends libapache2-mod-security2 \
 && rm -rf /var/lib/apt/lists/* \
 && a2enmod security2 proxy proxy_http headers
COPY waf.conf /etc/apache2/conf-available/waf.conf
COPY mini-waf.conf /etc/modsecurity/mini-waf.conf
RUN a2enconf waf
