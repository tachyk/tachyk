section: Fixed

- **Refresh host bridge ARP cache on pod netns setup/teardown and rotate pod IPAM**: Update `tachyk-br0` IPv4 neighbor entries via rtnetlink (`RTM_NEWNEIGH` / `RTM_DELNEIGH`) when builtin pod network namespaces are created or removed, rotate `IpamAllocator` across the node pod CIDR before reusing recently freed addresses, and keep existing idmapped volume views mounted across live projected volume refreshes.
