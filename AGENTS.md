# Repository guidance

## Pull request context

- Link the primary Linear ticket in the PR description. Read its requirements, acceptance criteria and relevant decisions before implementing or reviewing the change; state when ticket context is unavailable.
- For changes to shared APIs, queue messages, schemas or libraries, identify affected producer/consumer repositories. Reference open companion PRs as `owner/repo#123` or use an explicit branch reference `owner/repo@branch-name` when the companion code is unmerged. Links only select context for repositories already available to the reviewer.
- State which dependency revision or contract was validated. Do not assume a linked repository's default branch matches the deployed version.
- Keep the description short: what changed and why, ticket, relevant companion references, and validation performed. Include deployment order and rollback constraints when the change depends on coordinated releases. Say when there is no cross-repository impact; do not invent companion changes.

## Deployment configuration

- Treat everything under `deploy/`, including environment overlays and image
  overrides, as public. Commit only values approved for publication.
- Use the existing `secretKeyRef` pattern for credentials, tokens, and private
  keys. Use the existing `configMapKeyRef` pattern for non-secret configuration
  that is managed outside this repository.
- Reuse the reference names already present in the target environment. If you
  need a new Secret, ConfigMap, or key, coordinate with the deployment owner and
  verify it exists before rolling out a workload that requires it.
- Render the affected values with the chart version used by the target
  deployment. In the PR, list the environments changed, any new required
  references, and the companion change or rollout dependency.
