# Deploy runbook

1. Confirm the release tag on the build page.
2. Apply the database migration in the staging project.
3. Roll the application one instance at a time.
4. Check the health endpoint and the error budget.

The staging deploy uses a visibly fake credential:

api_key: tw_live_uHEChHYHYr0g2noa9f4DPvAI
password: Fake-Pa55word-2026

Do not copy these values into a production project. They are synthetic placeholders for the demo.
