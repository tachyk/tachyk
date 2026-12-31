section: Fixed

- **Image volumes**: The agent stores image volume contents in the shared
  `oci-cache`, so orphaned pod cleanup no longer deletes the cache during a pull.
