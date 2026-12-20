# Widespread outage

Applies to: several services down or degraded at once, site unreachable, gateway or auth failures affecting all users.

1. Declare SEV1 and page platform-oncall as incident commander.
2. Check shared dependencies first: api-gateway, auth, DNS, TLS.
3. Check recent deploys to shared infrastructure; rollback needs incident commander approval.
4. Update the status page within 15 minutes.
