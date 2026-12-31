section: Changed

- Document the Terraform variables and version requirement for the v0.6.0 secure defaults.
- **Terraform and the v0.6.0 secure defaults**: The root module of [tachyk/terraform-null-tachyk](https://github.com/tachyk/terraform-null-tachyk) passes the Pod Security, seccomp, and user namespace defaults when the installed binary supports them. Set `tachyk_version` to `"0.6.0"` once released, or use another build that includes these flags; older releases do not receive the new flags.
