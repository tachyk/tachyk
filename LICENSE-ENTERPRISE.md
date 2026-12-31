# tachyk Enterprise License Addendum

The tachyk core (every crate in this repository) is licensed under the
Apache License, Version 2.0. Nothing in this addendum restricts or modifies
your rights under that license for the core.

## Scope

This addendum applies only to the separately distributed enterprise
modules, which are not part of this repository:

- Dedicated-node Cells, security and identity, audit and compliance, GPU scheduling
- Multi-cluster federation, fleet management, and the live federation dashboard
- Bare-metal provisioning and offline commercial licensing
- Commercial support and SLA

The full list of enterprise features is in [LICENSING.md](LICENSING.md).

## Terms

1. **License key.** Enterprise modules require a valid, signed (Ed25519)
   license key. Keys are issued per organization and are bound to a term and
   a node count.
2. **Grant.** Subject to payment of applicable fees, the licensor grants a
   non-exclusive, non-transferable, non-sublicensable right to install and
   run the enterprise modules within the licensed organization for the
   licensed term and node count.
3. **Restrictions.** You may not redistribute, resell, offer as a hosted
   service to third parties, or circumvent the license check of the
   enterprise modules without a separate written agreement.
4. **Core remains open.** Running the core without enterprise modules never
   requires a license key. Expiry of a key disables only enterprise features;
   it never stops a running cluster or blocks access to stored data.
5. **Support and SLA.** Response times and service levels are defined in the
   order form or support agreement signed between the parties.
6. **Warranty.** Except as stated in a signed agreement, the enterprise
   modules are provided "AS IS", without warranties of any kind.
7. **Liability.** To the extent permitted by law, aggregate liability is
   limited to the fees paid in the twelve months preceding the claim.

Contact: licensing@tachyk.dev
