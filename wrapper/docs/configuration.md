# Configuration Reference

## Main Configuration (`wrapper/config/wrapper.yaml`)

### SQLMap
```yaml
sqlmap:
  source_path: ""          # Path to sqlmap package (auto-discovered if empty)
  api_host: "127.0.0.1"    # REST API host
  api_port: 8775           # REST API port
```

### Scanning
```yaml
scanning:
  default_profile: "quick"
  max_workers: 5
  requests_per_second: 2
  auto_approve: true
  concurrency:
    max_concurrent_scans: 3
    max_targets_per_scan: 100
```

### Scope
```yaml
scope:
  allowed_domains: []       # Whitelist of domains (empty = all allowed)
  excluded_domains: []      # Blacklist of domains
  excluded_paths: []        # Path patterns to exclude
  enforce_strict: true      # Reject out-of-scope targets
```

### Rate Limiting
```yaml
rate_limiting:
  enabled: true
  requests_per_second: 2
  delay_between_requests: 0.5
  max_retries: 3
```

### Discovery
```yaml
discovery:
  max_crawl_depth: 2
  max_urls: 500
  respect_robots_txt: true
```

### Storage
```yaml
storage:
  database_path: "wrapper/data/scans.db"
  results_retention_days: 90
```

### Logging
```yaml
logging:
  level: "INFO"
  file: "wrapper/logs/wrapper.log"
  max_size_mb: 100
  backup_count: 5
```

## Profiles (`wrapper/config/profiles.yaml`)

Define custom scan profiles with:
- `technique`: BEUSTQ (B=Boolean blind, E=Error-based, U=UNION query, S=Stacked queries, T=Time-based blind, Q=Inline queries)
- `level`: 1-5 (test intensity)
- `risk`: 1-3 (payload risk level)
- `threads`: concurrent threads
- `delay`: delay between requests (seconds)
- `timeout`: per-request timeout (seconds)
- `retries`: number of retries on failure
- `random_agent`: use random User-Agent
- `text_only`: compare pages by text content only
- `tamper_scripts`: list of SQLMap tamper scripts for WAF evasion

### Built-in Profiles

| Profile  | Level | Risk | Threads | Delay | Tamper Scripts |
|----------|-------|------|---------|-------|----------------|
| quick    | 1     | 1    | 5       | 0s    | none           |
| deep     | 5     | 3    | 2       | 1s    | between, randomcase, comment |
| stealth  | 1     | 1    | 1       | 5s    | space2comment, between |

## Targets (`wrapper/config/targets.yaml`)

Define targets with URL, HTTP method, POST data, parameters to test,
documentation notes, seed URLs, and crawl settings.

```yaml
targets:
  - url: "https://example.com/page.php?id=1"
    method: "GET"
    params:
      - "id"
    notes: "Test parameter -- authorized for security assessment"

sources:
  seed_urls:
    - "https://example.com"
  crawl: false

discovery:
  enabled: false
  max_depth: 2
```
