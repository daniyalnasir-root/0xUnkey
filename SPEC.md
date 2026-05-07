name: unkey
repo_name: 0xUnkey
subtitle: Unkeyed Header Cache Poisoning Probe and PoC Builder
naming_format: 2 (0xPrefixed)
purpose: Probe a target URL for unkeyed-header reflections, confirm cache-key bypass by re-fetching, and emit a working curl (or poc.html) per persistent poisoning. The user *exploits* — not just reads.
actionable_payoff: For each confirmed unkeyed header, prints a copy-paste curl that triggers the poisoned cache entry plus a verification curl proving persistence; on HTML reflection, writes a poc.html that demonstrates stored-XSS-via-cache impact.
language: python
why_language: Stdlib http.client + concurrent.futures + minimal regex matching keeps this single-file, no Go ceremony for a request-shaping tool.
features:
- 23 unkeyed-header probes drawn from PortSwigger + 2024-26 H1 disclosed reports
- Per-header reflection scan across body, Location, Set-Cookie, canonical, og:url
- Cache-persistence re-fetch (immediate + 5s delayed) to confirm the header is unkeyed
- Emits per-finding curl, optional poc.html for HTML-body reflections
- Colored narrative output; respects NO_COLOR; --emit curl|html|both
input_contract: --url required (https?://...); optional --header H:V (repeatable, sent on every probe), --cookies STR, --method GET, --timeout 10, --threads 4, --emit curl|html|both, --out DIR, --no-color, --insecure.
output_contract: Per probe, a paragraph: status of reflection, persistence verdict (confirmed / key-bound / no reflection), and the emitted artifact path or curl. Final summary line. Exit 0 on completion (even if zero findings); 1 on user error; 2 on runtime fail.
output_style: colored-narrative
safe_test_target: https://httpbin.org/anything and https://example.com (both cooperative, no auth, idempotent GET).
synonym_names: 0xCacheBend, 0xRekey, 0xPoisonKey
source_inspiration_url: https://portswigger.net/research/practical-web-cache-poisoning
