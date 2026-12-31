section: Security

- **Appliance export stage**: The final export-only stage of the appliance Dockerfile declares the non-root user 65532. The appliance build instructions select the `uki-builder` stage for assembling signed UKIs.
