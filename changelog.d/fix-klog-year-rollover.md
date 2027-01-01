section: Fixed

- **Container log timestamps**: Kubernetes log lines without a year are assigned to the most recent matching date, including when they are read more than a month after the end of the previous year. Small future clock skew is preserved, including across New Year, and February 29 is mapped to a leap year.
