# Data loss or corruption

Applies to: deleted, overwritten, truncated or corrupted records, failed migrations, jobs touching the wrong rows.

1. Stop the writer: pause the job or feature flag. Pausing needs owner approval.
2. Do not attempt automated restores. Restores are done by the data owner from backup.
3. Page the owning team and record the affected tables and time range.
4. Notify downstream owners (finance for invoices).
