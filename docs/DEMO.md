# ThreatLens offline demo

## Prepare

Install dependencies and download any container images while online. Start the local stack and provision an analyst or admin account using the [README](../README.md). For the walkthrough, start with a disposable empty database or project. Keep `THREATLENS_AI_ENABLED=0` and `THREATLENS_OTX_ENABLED=0`. Once the stack is up, the walkthrough can run without internet access. It uses synthetic records throughout.

## Five-minute walkthrough

| Step | Show | What to verify |
| --- | --- | --- |
| 1. Sign in and load activity | From **Overview**, load **Normal authentication**, then **Related security activity**. | An empty workspace has 12 baseline events and 9 related events. Switch **Event activity** to **Authentication** to compare successful and failed sign-ins. **View hourly event counts** exposes the same data in a table. |
| 2. Triage a detection | Open **Alert queue** and choose **Successful login after failures**. Expand a linked evidence row. Set status to **Investigating**, assign a demo analyst, and save. | The linked events show failures followed by a success. **Audit history** records the status and assignment change. |
| 3. Ask the offline analyst | Select **What should I investigate?** and choose **Analyze offline**. | Observed evidence links to stored events. Hypotheses and suggested actions appear in separate sections. |
| 4. Document the incident | Create an incident from the alert, open it, and link the **Unexpected privilege change** alert. Record a finding, record a remediation action, and mark it complete. | Direct alert evidence and contextual matches have distinct labels. The timeline shows the investigation actions. Download the incident text report, then find the case under **Recent incidents** on Overview. |
| 5. Show intelligence and reporting | On **Threat intelligence**, choose **Use demo indicator**, then **Look up locally**. From **Reports**, download the metrics CSV and incident register CSV. | The lookup names the ThreatLens simulation dataset as its source. The downloaded reports include aggregate metrics and the recorded incident. |

Suggested finding: “A successful login followed repeated failures on the same host, account, and source. Authorization remains unverified.”

Suggested remediation: “Confirm the login with the account owner and review active sessions before making access changes.”

## Optional follow-up

- Replay **Related security activity** during the same UTC hour to show that it adds no duplicate events.
- Open **Log management** and import the [JSON fixture](../backend/tests/fixtures/events.json). Import the equivalent [CSV fixture](../backend/tests/fixtures/events.csv) and show the duplicate count. These fixtures use fixed timestamps, so find them in Log management, which searches across stored history.
- Open **Security audit** with an admin account, or sign in as a viewer to demonstrate read-only access.

Use Tab to traverse the interface. The skip link moves focus to the current page, and Enter or Space opens native evidence and hourly-data disclosures.
