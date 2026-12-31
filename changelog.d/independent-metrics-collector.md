section: Changed

- **Development observability**: Engineering metrics are collected every five minutes by a systemd timer on `tachyk-metrics`, independently of GitHub Actions. The stale-data alert now fires after 10 minutes and sends email notifications.
