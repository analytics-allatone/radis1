GeoIP database for country blocking and countries in WAF events (optional).

Supported: MaxMind GeoLite2-Country.mmdb or GeoLite2-City.mmdb (free, account required:
https://dev.maxmind.com/geoip/geolite2-free-geolocation-data), GeoIP2 Country/City, and
DB-IP "IP to Country Lite" (dbip-country-lite-YYYY-MM.mmdb, https://db-ip.com/db/lite.php).

You do not have to put the file here: setup-waf.sh finds it in this folder, the folder above
the gateway folder, /u01 (any depth), /opt, /srv, /data, /usr/share/GeoIP, /var/lib/GeoIP,
/etc/GeoIP, or wherever you point it:   sudo bash setup-waf.sh ... --geoip /u01/geo/GeoLite2-City.mmdb
It proves the file with a real lookup, and the console (WAF → Gateways) shows per gateway which
database is loaded and its build date — or a warning when geo blocking is configured without one.
