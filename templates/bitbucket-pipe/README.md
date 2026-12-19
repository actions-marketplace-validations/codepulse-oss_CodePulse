# CodePulse Bitbucket Pipe

100% Free self-hosted or Docker-based pipe for **Bitbucket Pipelines**.

## Usage in `bitbucket-pipelines.yml`

```yaml
pipelines:
  pull-requests:
    '**':
      - step:
          name: CodePulse Review & SAST Gate
          image: node:22-bookworm-slim
          script:
            - npx -y @codepulse-oss/cli@3.4.5 review --from "origin/${BITBUCKET_PR_DESTINATION_BRANCH}" --to HEAD --mode debate --wait
```
