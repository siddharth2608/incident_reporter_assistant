# Post-deploy regression

Applies to: error rate or latency increase shortly after a deploy to the affected service or one of its dependencies.

1. Compare error onset with deploy time. Within two hours is a strong hint, not proof.
2. Page the owning team of the deployed service.
3. Rollback is the default mitigation but needs on-call approval; check for schema migrations first.
4. If errors continue after rollback, the deploy was not the cause. Keep investigating.
