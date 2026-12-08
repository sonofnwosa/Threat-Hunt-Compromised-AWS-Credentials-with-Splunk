# Threat Hunt: Compromised AWS Credentials with Splunk (BOTS v3)
 
A proactive threat hunt in a home-built Splunk SIEM. The hunt searches about 1.9 million events from Splunk's public Boss of the SOC v3 (BOTS v3) dataset for stolen AWS credentials, then reconstructs how the key leaked and how the response unfolded.
 
> Full write-up: [Threat Hunt Full Report (PDF)](Threat%20Hunt%20Full%20Report.pdf)
 
## Objective
 
Build a local SIEM, load a realistic dataset, and test one hypothesis from MITRE ATT&CK **T1078 (Valid Accounts)**: if AWS credentials were compromised, one identity would make unusual, state-changing calls from unfamiliar IPs or tools.
 
The hunt worked from broad to narrow: map every action in AWS CloudTrail, group activity by identity, build a timeline for the suspect, split successes from failures, then pivot on the attacker's IPs and the access key to check for anything else. The result was written up as a report that keeps facts, inferences and verification separate.
 
### Key findings
 
| Question | Answer |
|---|---|
| Was a credential compromised? | Yes. The `web_admin` identity was used by an outsider for about 13 minutes. |
| What did the attacker try? | Reconnaissance, persistence (creating a user and access keys) and 576 server launches. |
| What worked? | 17 of 646 calls: 16 identity checks and one request for temporary credentials. |
| Impact? | Near zero. Every state-changing call failed, partly from least privilege and partly from account quotas. |
| How did it leak? | AWS reported the key and secret in a public GitHub repository (taken from an AWS Support email in the data, not verified by me). |
| How fast was the response? | The key was disabled about 20 minutes after the first malicious call. |
 
### MITRE ATT&CK mapping
 
| Technique | Evidence | Result |
|---|---|---|
| T1078 Valid Accounts | Legitimate key used by an unauthorized party | Succeeded |
| T1098 Account Manipulation | `CreateAccessKey` attempt | Attempted, denied |
| T1136.003 Create Account: Cloud Account | `CreateUser` attempt | Attempted, denied |
| T1526 Cloud Service Discovery | `DescribeInstances`, `ListBuckets`, `DescribeKeyPairs` | Attempted, mostly denied |
| T1496 Resource Hijacking | 576 `RunInstances` attempts, consistent with cryptomining (inference) | Attempted, failed |
| T1552.001 Unsecured Credentials: Credentials In Files | Credentials file in a public repository, as reported by AWS Support | Root cause (suggested mapping) |
 
### Skills Learned
 
- Building a SIEM lab with Splunk Enterprise in Docker on Windows 11 (WSL 2), including troubleshooting installs and memory limits.
- Writing Splunk (SPL) searches to count, group, filter and pivot across 107 sourcetypes.
- Reading AWS CloudTrail events: identities, access keys, user agents, error codes and source IPs.
- Running a hypothesis-driven hunt and learning that volume is not guilt: the noisiest account was a harmless read-only service account.
- Telling attempted actions from successful ones, and finding out why failed calls failed.
- Enriching IP addresses (ownership, hosting type, reputation) and judging how much weight that evidence deserves.
- Reconstructing an incident timeline from several log sources: cloud audit logs, captured email and host command logs.
- Mapping findings to MITRE ATT&CK, and separating observation from inference in a written report.
 
### Tools Used
 
- Splunk Enterprise (Docker image `splunk/splunk`) as the SIEM, with the pre-indexed BOTS v3 dataset.
- Docker Desktop with WSL 2 on Windows 11.
- AWS CloudTrail logs (`aws:cloudtrail`), plus `stream:smtp`, `osquery:results` and `aws:description` events.
- AbuseIPDB for IP ownership and reputation lookups.
- MITRE ATT&CK for technique mapping.
- PowerShell, `certutil` (MD5 checksum) and `docker` commands for setup.
 
## Steps
 
Every screenshot is followed by a short note explaining what it shows.
 
### 1. Check the machine
 
![Ref 1](images/ref-01-virtualization.png)
 
*Ref 1: Task Manager showing hardware virtualization enabled on an Intel Core i3-10110U. Docker needs this to run Linux containers.*
 
### 2. Install WSL 2 and Docker Desktop
 
![Ref 2](images/ref-02-wsl-version.png)
 
*Ref 2: `wsl --version` confirming WSL is installed. The built-in `wsl --install` failed with a "catastrophic failure" error, so WSL was installed from the official MSI file.*
 
![Ref 3](images/ref-03-docker-running.png)
 
*Ref 3: Docker Desktop with "Engine running" and `docker --version` in PowerShell.*
 
### 3. Cap memory so Splunk cannot starve Windows
 
![Ref 4](images/ref-04-memory-cap.png)
 
*Ref 4: A `.wslconfig` file limiting WSL to 6 GB of RAM, 4 processors and 8 GB of swap, and the check that Docker reports about 5.8 GB.*
 
### 4. Start Splunk
 
![Ref 5](images/ref-05-container-healthy.png)
 
*Ref 5: `docker ps` showing the `splunk` container as healthy after first-time setup, which took a while on a 2-core CPU.*
 
![Ref 6](images/ref-06-splunk-home.png)
 
*Ref 6: The Splunk web interface at `http://localhost:8000` after logging in.*
 
### 5. Load the BOTS v3 dataset
 
![Ref 7](images/ref-07-checksum.png)
 
*Ref 7: MD5 checksum of the downloaded archive matching the published value, so the file is intact.*
 
![Ref 8](images/ref-08-ownership.png)
 
*Ref 8: The dataset folder owned by the `splunk` user, followed by a container restart. The data is pre-indexed, so no Universal Forwarder was needed. In production, logs would be shipped by one.*
 
![Ref 9](images/ref-09-sourcetypes.png)
 
*Ref 9: First search over all time: 1,944,092 events across 107 sourcetypes, confirming the data loaded.*
 
### 6. Hunt: map, identify, timeline
 
![Ref 10](images/ref-10-event-names.png)
 
*Ref 10: Count of CloudTrail actions (6,571 events, 113 action types). A map of what happened, not who did it.*
 
![Ref 11a](images/ref-11a-identities-splunk-access.png)
 
*Ref 11a: Activity grouped by identity. `splunk_access` is the busiest (4,091 events), but every action is read-only (Describe, Get, List, Decrypt), so it is the expected service account.*
 
![Ref 11b](images/ref-11b-identities-web-admin.png)
 
*Ref 11b: The same search, further down. `web_admin` (646 events) has a small, unusual mix of calls, including CreateUser, CreateAccessKey and RunInstances, so it becomes the suspect. `bstoll` (615 events) looks like a normal human admin.*
 
![Ref 12](images/ref-12-timeline.png)
 
*Ref 12: Timeline for `web_admin`. Six calls from one IP land in the same second, then about one `RunInstances` call per second, using Boto3 scripts from several machines.*
 
### 7. Successes versus failures
 
![Ref 13](images/ref-13-success-failure.png)
 
*Ref 13: Outcome of every `web_admin` action: 17 successes and 629 failures. Only 185 of the 576 `RunInstances` failures were permission denials. The rest were quota or invalid-request errors.*
 
### 8. Investigate the IPs and the key
 
![Ref 14](images/ref-14-ip-search-all-sourcetypes.png)
 
*Ref 14: A text search for the four attacker IPs across all 107 sourcetypes, not just CloudTrail. All 646 matching events are in `aws:cloudtrail` and none are in the other 106 sourcetypes, so the IPs never appear in the host, network or email logs. A text search can miss other IP formats, so this means no hits, not necessarily no activity.*
 
Each IP was then looked up for ownership and reputation. All four are data center, hosting or cloud addresses, which supports an attacker hiding their origin but does not identify them.
 
![Ref 15a](images/ref-15a-ip-139-198-18-205.png)
 
*Ref 15a: 139.198.18.205, the source of 637 of the 646 calls, including every `RunInstances` attempt. It belongs to Yunify Technologies (AS59078), a data center and hosting network that geolocates to Beijing, with no abuse reports.*
 
![Ref 15b](images/ref-15b-ip-35-153-154-221.png)
 
*Ref 15b: 35.153.154.221, the source of the six same-second IAM calls. It is an Amazon address (AS14618) in Ashburn, Virginia, with an EC2 hostname, so the calls came from a server rented on AWS. No abuse reports.*
 
![Ref 15c](images/ref-15c-ip-82-102-18-111.png)
 
*Ref 15c: 82.102.18.111, the source of two calls made with the ElasticWolf desktop client. It belongs to M247 (AS9009), a hosting provider that geolocates to France. It has 6 old abuse reports, with the latest 4 years ago.*
 
![Ref 15d](images/ref-15d-ip-209-107-196-112.png)
 
*Ref 15d: 209.107.196.112, the source of one call from a Windows Server host. It belongs to Strong Technology (AS62651), a data center and hosting network that geolocates to Kyiv. It has 73 abuse reports, the latest 2 years ago, but all of them postdate the 2018 activity, so they are weak evidence.*
 
![Ref 16a](images/ref-16a-key-id-search.png)
 
*Ref 16a: A text search for the compromised key ID across all sourcetypes. Besides `aws:cloudtrail` (10 events), the key also appears in `osquery:results` (3), `aws:description` (1) and `stream:smtp` (1), so it left traces in host, configuration and email logs.*
 
![Ref 16b](images/ref-16b-leak-notice-and-commands.png)
 
*Ref 16b: Those non-CloudTrail events in time order. A configuration snapshot (09:08) shows the key was active and never used. An AWS Support email (09:16:55) says the key and its secret are public in a GitHub repository. Three host log entries (09:30 to 09:35) show an `aws_ir` command being run to disable the key.*
 
![Ref 16c](images/ref-16c-key-disabled.png)
 
*Ref 16c: The `UpdateAccessKey` event at 09:36:12 that set the key to Inactive, made by the `bstoll` admin from the AWS console without MFA. That is about 20 minutes after the first malicious call.*
 
## Lessons Learned
 
- Volume is not guilt. Group by identity and behavior before judging.
- Keep observation, inference and verification separate, and label each.
- Failed calls are evidence too. Check why they failed.
- Behavior is harder for an attacker to hide than IP addresses.
- Disabling a leaked key does not end temporary sessions it already issued, so a deny policy on the user is also needed.
 
## Limitations
 
- Only CloudTrail was examined in depth. Host, network and email logs were searched only for the four attacker IPs and the key ID.
- Cryptomining intent and the leak route are inferences, since the logs do not show what the servers were for or how the key was published.
- IP reputation data postdates the 2018 activity and is weak evidence.
- Timestamps in the dataset are not fully consistent (for example the AWS email header date), so timing relies on Splunk's capture time.
 
## Credits
 
Dataset: [Splunk Boss of the SOC v3 (BOTS v3)](https://github.com/splunk/botsv3). All data is simulated and public.
 
