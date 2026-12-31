section: Fixed

- **Container publishing**: The container workflow signs and attests the digest returned by the image push, and retries a temporarily unavailable digest lookup with bounded backoff before publishing.
