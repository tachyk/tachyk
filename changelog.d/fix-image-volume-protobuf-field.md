section: Fixed

- **Image volumes**: Protobuf decoding now reads `VolumeSource.image` from field 30, so pods that use an image volume keep the image reference and mount the pulled image contents.
