# Suggested next upgrades

1. Add DNS-over-HTTPS resolver selection (with explicit privacy notice and user choice).
2. Add DNSSEC status checking with a validating resolver; do not infer validation from merely finding DNSKEY records.
3. Add domain change tracking by comparing current A/AAAA/MX/NS answers with prior checks.
4. Add allowlisted threat-intelligence API integration only after the user chooses a provider and understands what domains are shared.
5. Add optional macOS DNS log ingestion from documented local sources, with clear permissions and retention controls. This is separate from the current on-demand lookup monitor.
