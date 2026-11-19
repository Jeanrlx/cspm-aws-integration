# CSPM AWS → CrewAI Integration ☁️🛡️

> Cloud Security Posture Management (CSPM) pipeline: collects live security posture data from AWS and sends it to an AI agent (CrewAI) that analyzes misconfigurations and generates a vulnerability report.

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-boto3-FF9900?logo=amazonaws&logoColor=white)
![CrewAI](https://img.shields.io/badge/AI%20Agent-CrewAI-6E40C9)

---

## How it works

```
AWS account ──(boto3, read-only)──► aws_collector.py ──► JSON snapshot
                                                            │
                                                            ▼
                         crewai_client.py ──► CrewAI agent (kickoff → polling)
                                                            │
                                                            ▼
                                            Vulnerability report (.json)
```

1. **Collect:** `aws_collector.py` reads the account configuration with a **read-only** IAM policy.
2. **Analyze:** `crewai_client.py` sends the snapshot to a CrewAI agent, starts the run and polls the status until it finishes.
3. **Report:** the final vulnerability report is printed and saved as `cspm_report_<timestamp>.json`.

## What is checked

| Service | Data collected | Examples of risks detected |
|---|---|---|
| **IAM** | Users, MFA, access keys, inline/attached policies, roles, password policy | Users without MFA, `AdministratorAccess` on users, no password policy |
| **EC2 / VPC** | Security groups, instances, IMDS settings, VPCs | SSH (22) / RDP (3389) open to `0.0.0.0/0`, IMDSv1 enabled, default VPC in use |
| **S3** | Public Access Block, versioning, encryption, logging | Buckets without public access block or encryption |
| **CloudTrail** | Trails, multi-region, log validation, logging status | Single-region trail, log file validation disabled |
| **RDS** | Public access, encryption, Multi-AZ, backup retention | Publicly accessible database, no encryption, no backups |

## Quick start

```bash
git clone https://github.com/Jeanrlx/cspm-aws-integration.git
cd cspm-aws-integration
pip install -r requirements.txt
```

### 1. AWS credentials (read-only)

Create an IAM user or role with the policy in [`config/iam_policy_cspm_readonly.json`](config/iam_policy_cspm_readonly.json), then configure it:

```bash
aws configure            # or use --profile <name>
```

### 2. CrewAI connection

Copy `.env.example` and fill in your CrewAI deployment values:

```bash
CREWAI_BASE_URL=https://your-crew-url
CREWAI_BEARER_TOKEN=your-token
```

> Never commit your `.env` file — it is already listed in `.gitignore`.

### 3. Run

```bash
python main.py                    # real AWS scan + AI analysis
python main.py --mock             # demo with intentionally vulnerable sample data (no AWS needed)
python main.py --collect-only     # only collect and save a snapshot
python main.py --file snap.json   # analyze a saved snapshot
python main.py --check-crew       # check if the CrewAI agent is online
python main.py --region sa-east-1 --profile audit
```

## Project structure

```
.
├── main.py                         ← CLI entry point (modes: real, mock, file, collect-only)
├── src/
│   ├── aws_collector.py            ← AWS data collection (IAM, EC2, S3, CloudTrail, RDS)
│   └── crewai_client.py            ← CrewAI kickoff, status polling and report extraction
├── config/
│   └── iam_policy_cspm_readonly.json ← least-privilege IAM policy
├── .env.example
└── requirements.txt
```

## Security decisions

- **Least privilege:** the collector only needs read-only permissions.
- **No secrets in code:** credentials come from the AWS CLI profile and environment variables.
- **Mock mode:** lets you test the full pipeline without touching a real AWS account.
- **Fault tolerant:** if one service fails, the error is recorded and the scan continues with the others.

## Stack

Python · boto3 · requests · CrewAI (AI agents) · AWS (IAM, EC2, S3, CloudTrail, RDS)

## Author

**Jean Rodrigues** · Cybersecurity Analyst & Python Developer · [@Jeanrlx](https://github.com/Jeanrlx)
