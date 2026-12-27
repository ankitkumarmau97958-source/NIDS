Drop MaxMind-format databases here (`*.mmdb`); the enricher loads every file at start.

Free options:
* DB-IP Lite (CC BY 4.0, no account): https://db-ip.com/db/lite.php  -> dbip-country-lite-YYYY-MM.mmdb, dbip-asn-lite-YYYY-MM.mmdb
* MaxMind GeoLite2 (free account + licence key): GeoLite2-Country.mmdb, GeoLite2-ASN.mmdb

`geo-lab.json` (CIDR overrides) is checked first, so lab / documentation ranges resolve without any database.
