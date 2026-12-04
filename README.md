# MEGA.dev S02E04 remote worker

This repository runs job 1 (`incident-lookup`) in a manually dispatched GitHub Actions workflow.
The worker reads the course skill from the job's MCP server, follows its required tool sequence,
submits the redacted record, and emits its result, receipt, and token-redacted request/reply audit
inside an AES-256-GCM encrypted log line.

The MCP capability URL and the output-encryption key are supplied as GitHub Actions secrets. They
are not stored in this repository. The workflow uses a standard GitHub-hosted Ubuntu runner.

Dispatch workflow `job1.yml` from the Actions tab after configuring `JOB_MCP_URL` and `OUTPUT_KEY`.
