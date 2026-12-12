# Bank Auth Audit Analyzer

Authentication and access log anomaly analyzer for banking audit trails, SOC triage, and incident investigation.

## Detections Included
- **BRUTE_FORCE_ATTEMPTS:** Detects repeated failed authentication attempts for the same user/IP within a configurable sliding window.
- **FAILED_THEN_SUCCESS_LOGIN:** Flags a successful login occurring shortly after multiple recent failed attempts (potential credential compromise).
- **OFF_HOURS_ACTIVITY:** Flags access events occurring outside configured operating hours (UTC).

## CLI Usage & Report Export
```bash
npm test
npm run analyze
node src/cli.js --input=data/sample-auth-logs.json --format=csv --out=/tmp/auth-alerts.csv
```
