# Bank Auth Audit Analyzer

Authentication and access log anomaly analyzer for audit trails and security monitoring workflows.

## Detections Included
- **BRUTE_FORCE_ATTEMPTS:** Repeated authentication failures within a configurable time window.
- **FAILED_THEN_SUCCESS_LOGIN:** Successful login shortly after multiple recent failures.
- **OFF_HOURS_ACTIVITY:** Activity outside configured operating hours (UTC).

## Run Tests & CLI
```bash
npm test
npm run analyze
```
