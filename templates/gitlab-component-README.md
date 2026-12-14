# CodePulse GitLab CI/CD Component

Publish and reuse CodePulse inside **GitLab Cloud (`gitlab.com`)** or **Self-Hosted GitLab** for **$0** using GitLab CI Components.

## Usage in `.gitlab-ci.yml`

```yaml
include:
  - component: gitlab.com/codepulse-oss/codepulse/codepulse@3.4.1
    inputs:
      mode: debate
      ai_provider: pollinations-free
      fail_on_blocker: true
```

To use BYOK Gemini / OpenAI / Anthropic / OpenRouter instead of keyless `pollinations-free`, set `CODEPULSE_AI_API_KEY` (masked CI variable) and pass `ai_provider: gemini`.
To post inline Merge Request discussions and commit statuses back to GitLab automatically, set `GITLAB_TOKEN` (`api` scope) as a CI/CD variable.
