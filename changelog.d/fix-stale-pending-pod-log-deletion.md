section: Fixed

- Node agent no longer deletes a bound pod's workdir and logs when a stale Pending watch event arrives after reconcile has already started that pod.
